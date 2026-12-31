# SPDX-License-Identifier: Apache-2.0
"""hooks: install, run and inspect the Claude Code hooks that enforce the routing rules in agents.yaml.

    safo hooks install [--settings PATH] [--mode warn|block]   add the probe and the guard to a settings.json
    safo hooks probe                                           SessionStart: is the local LLM reachable?
    safo hooks stop                                            Stop: warn on an unsearched "not found" (warn only)
    safo-guard                                                 PreToolUse (Agent, Bash): check the brief, or the wait
    safo hooks guard                                           the same, as already installed lines call it (legacy)
    safo hooks mode warn|block                                 warn reports; block denies a dispatch that breaks a rule
    safo hooks status                                          the mode and the counts

`probe` and `guard` fail open on hook errors. A fixed warning and bounded diagnostic visibly report degradation.
The guard writes its decision first and persists afterwards (best effort, bounded), so a logging failure cannot lose it.
Limits: a same-user process that signals the guard (SIGSTOP or SIGKILL) produces no decision; the host then proceeds;
this is not closed by the guard.
"""

from __future__ import annotations

import codecs
import contextlib
import datetime as dt
import errno
import io
import json
import math
import os
import re
import select
import shlex
import shutil
import stat
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum, auto
from pathlib import Path
from time import time as wall_clock  # immune to the monotonic-clock stand-in some tests install
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast

import safo
from safo import denialbreaker, gemini, guardcapture, guardlog, leadwait, localdraft, output, tracking
from safo import hooks as dispatch_hooks
from safo.agentsfile import AgentsFile
from safo.approvalbroker import client as approvalbroker_client
from safo.bounded import MAX_BYTES, loads
from safo.context import LocalContext
from safo.errors import EXIT_OK, ConfigError
from safo.guardlog import (
    APPEND_LOCK_TIMEOUT,
    CHECK_MS_CAP,
    MODES,
    WARNING,
    bounded_read,
    config_dir,
    file_lock,
    guard_lines,
    mode_health,
    read_mode,
    state_dir,
    warning_for,
)
from safo.hooks import (
    AGENT_TOOLS,
    BASH_TOOL,
    COMMAND,
    CONFIG_REPROBE_TIMEOUT_SECONDS,
    GUARD_TIMEOUT_SECONDS,
    LEAD_WAITS,
    REPROBE_SLACK_SECONDS,
    REPROBE_TIMEOUT_SECONDS,
    Verdict,
    append_log,
    attempt_path,
    bind_repo,
    check_dispatch,
    claim_notice,
    configured_runner_backends,
    decide,
    guard_forms,
    guard_output,
    guard_timeout_report,
    heavy_mode_notice,
    installed_guard_timeout,
    is_safo_path,
    latest_runner_job,
    log_record,
    merge_hint_signature,
    merge_settings,
    notice_unclaimed,
    probe_all,
    probe_runner_detail,
    probe_state,
    prune_state,
    read_bound_repo,
    read_state,
    refresh_bound_repo,
    reprobe,
    save_state,
    session_message,
    session_output,
    session_repo_path,
    state_health,
    state_path,
    write_text,
)
from safo.localfiles import add_agents_arguments, load_agents_for
from safo.modes import LocalMode, register_local
from safo.stophook import run_stop

if TYPE_CHECKING:  # imported only where needed: the guard's entry never loads argparse or the Gemini mode
    import argparse

    from safo.geminibrief import ApprovalCheck

LOOKUP_RESERVE_SECONDS = 2.0  # a re-probe leaves at least this much of the hook's budget for the issue lookup
MIN_REPROBE_TIMEOUT_SECONDS = 0.5  # below this per request a re-probe is skipped, not attempted
FAILSAFE_CONFIG_SECONDS = 2.0  # bounded configuration read on the degraded path
LOG_MARGIN_SECONDS = 1.0  # the log wait ends this long before the host's timeout
MIN_LOG_WAIT_SECONDS = 0.05  # with less than this left before that, the append is skipped, never stretched past it
LOG_FAILED_NAME = "log-failed"  # presence marker: the last best-effort log write failed; the next guard run reports it
LOG_FAILED_NOTICE = "previous log write failed"
LOG_MARKER_UNUSABLE = "log-failed marker unusable"  # a directory, FIFO, link or foreign file sat where the marker goes
CONFIG_TIMEOUT_NOTICE = "budget exceeded: configuration load timed out, rules disabled"
NOTICES_SKIPPED = "notices skipped: state folder slow"  # fixed text: learning it needs no filesystem call
MODE_SLOW_NOTICE = "state folder slow: mode file skipped"  # the mode read did not finish: fail closed (block)
STATE_SLOW_NOTICE = "state folder slow: probe state skipped"  # a pre-decision state operation did not finish
OUTAGE_REMINDER_BUDGET_SECONDS = 1.5
PROBE_NOTICE_TIMEOUT_SECONDS = 0.5  # optional SessionStart notices never stall startup on a wedged mount
NOTICE_IO_CAP_SECONDS = 1.0  # first-notice flag and marker inspection together get at most this long before the emit
MAX_SIDE_OBJECTS = 8  # `.log-failed.junk.*` entries kept in the state folder; at the cap nothing more is moved aside
SIDE_PREFIX = ".log-failed.junk."
SIDE_NAME = re.compile(re.escape(SIDE_PREFIX) + r"[0-9]+-[0-9a-f]{12}")  # exactly what remove_junk names a side object
SIDE_PRUNE_AGE_SECONDS = 300.0  # an object younger than this (by ctime, which a rename updates) is never pruned
EXEMPT_JOIN_GRACE_SECONDS = 0.25  # the guard waits this long past the touch deadline for the exemptions worker
TOUCH_TAIL_SECONDS = 1.0  # a key touch ends this long before decide_by: time to check it and write the decision
LIMIT_MARGIN_SECONDS = 0.25  # no wait ends later than this before the host's timeout, measured from process start
POST_GRACE_SECONDS = 0.5  # after the hard limit the post-delivery work gets this long, still inside the host timeout
NOTICE_IO_MIN_SECONDS = 0.25  # and at least this long, even when the clock is already past its limit
Ident = tuple[int, int, int, int, int]  # st_dev, st_ino, st_mode, st_mtime_ns, st_size: what sat at the name
CONFIG_MIN_WAIT_SECONDS = 0.25  # a load is always given this long, even when the clock is already past its deadline
EXIT_BLOCK = 2  # the host reads exit 2 from a PreToolUse hook as "block this call"
EXIT_NOT_DELIVERED = 1  # any other non-zero exit is a non-blocking error to the host
BUDGET_NOTICE = "budget exceeded: lookups skipped"
TERMINAL_WAIT_SECONDS = 0.25  # how long a terminal on standard input gets to deliver an event before it is a person
STDIN_TIMEOUT_SECONDS = 5.0  # a host writes the event at once; a silent standard input is a hung host, not a slow one


HARD_LIMIT_BYTES = 8 * 1024 * 1024  # the most of an oversized event that is read and checked for Gemini markers
ISOLATED_CHECK_SECONDS = 1.5  # the separate Gemini check run when another rule raised
SHELL_CHECK_FLOOR_SECONDS = 3.0  # the shell check's budget on an idle machine (was a fixed 1.5 s before #615)
SHELL_CHECK_CAP_SECONDS = 5.0  # the most it is ever given: a quarter of the 20 s hook timeout, so a decision is written
DRAIN_SECONDS = 4.0  # the most time reading and checking the rest of an oversized event may take
_COMMAND_EXPANSION = re.compile(
    r"(?m)(?:^|[;&|(`]|\b(?:env|exec|eval|do|then|else|command|nohup|sudo)\s)\s*[\"']?\$[\w{(@*#?!\\\\-]"
)  # an expansion where a command word would stand
MAX_REFERENCED = 50_000  # referenced names remembered while scanning an event; more is treated as a marker
_JSON_ESCAPE = re.compile(r'\\(?:u([0-9a-fA-F]{4})|([nrtbf"\\/]))')
_JSON_SIMPLE = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f"}


class EventStream:
    """Standard input as the guard reads it: a real descriptor with `select` (so a writer that never writes or never
    closes cannot hold the hook), anything else (a test's StringIO) with plain bounded reads."""

    def __init__(self, ctx: LocalContext) -> None:
        self.stream = ctx.stdin if ctx.stdin is not None else sys.stdin
        try:
            self.fd: int | None = self.stream.fileno()
        except (AttributeError, OSError, ValueError):  # io.UnsupportedOperation is both OSError and ValueError
            self.fd = None

    def read(self, size: int, deadline: float) -> bytes:
        """Up to `size` bytes, b"" at the end of the stream; TimeoutError when none arrive before `deadline`."""
        if self.fd is None:
            data = self.stream.read(size)
            return data.encode("utf-8", "replace") if isinstance(data, str) else data
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([self.fd], [], [], left)[0]:
            raise TimeoutError("no event on standard input")
        return os.read(self.fd, size)


class EventTimeout(TimeoutError):
    """No event arrived in time. `partial` is whatever bytes had arrived, so they can still be checked."""

    def __init__(self, partial: bytes) -> None:
        super().__init__("no event on standard input")
        self.partial = partial


EXEMPTION_DENIAL = "exemption-write"  # a call that would change the owner's exemptions file (#1084), same shape
SERVICE_DENIAL = "gemini-deny"  # the diagnostic and decision code of a denial by the model-service rules (#364)
BREAKER_RESET_DENIAL = "denial-breaker"  # a Bash call trying to reset the denial circuit breaker (#1022/#1303)


class GeminiEventDeny(Exception):
    """The Gemini rules deny a dispatch whose event or agents file could not be used. `code` is the diagnostic."""

    def __init__(self, code: str, reason: str, check_ms: int | None = None) -> None:
        super().__init__(reason)
        self.code = code
        self.reason = reason
        self.check_ms = check_ms  # how long the shell check ran (#615), only for a check that did not finish


class OversizeEvent(ValueError):
    """The event exceeds the cap; retain only its bounded prefix."""

    def __init__(self, prefix: bytes = b"") -> None:
        super().__init__("oversized event")
        self.prefix = prefix[:4096]


def _json_unescape(m: re.Match[str]) -> str:
    return chr(int(m.group(1), 16)) if m.group(1) else _JSON_SIMPLE.get(m.group(2), m.group(2))


class EventScan:
    """Bounded, stateful marker detection over a stream of bytes, for an event that cannot be parsed. Each chunk is
    checked together with the end of the one before (a marker cannot hide across a boundary), after the same
    normalization the brief scan uses: JSON `\\uXXXX` escapes decoded, the text folded (fullwidth and look-alike
    letters, invisible characters), quotes and backslashes removed. It reports a marker when the words `safo` and
    `gemini` have both been seen, or the vendor host, an SDK name or the paid config name, or a decode-to-shell form."""

    OVERLAP = 160

    def __init__(self, deadline: float) -> None:
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self.tail = ""
        self.safo = self.gemini = self.hit = self.conceal = self.capped = False
        self.risk = self.command_expansion = self.expansion = False
        self.assigned: set[str] = set()
        self.referenced: set[str] = set()
        self.deadline = deadline

    def _tick(self) -> None:
        if time.monotonic() > self.deadline:
            raise TimeoutError("the event could not be checked in time")

    def feed(self, chunk: bytes) -> None:
        from safo import geminibrief  # deferred: it loads the Gemini mode, which the guard's entry must not at import

        if time.monotonic() > self.deadline:
            raise TimeoutError("the event could not be checked in time")
        window = self.tail + self.decoder.decode(chunk)
        self.tail = window[-self.OVERLAP :]
        text = _JSON_ESCAPE.sub(_json_unescape, window) if "\\" in window else window
        lowered = text.lower()
        views = [lowered]
        stripped = geminibrief._strip(lowered)
        if stripped != lowered:
            views.append(stripped)
        if text != window or not window.isascii():
            folded = gemini.fold(text).lower()
            if folded != lowered:
                views.append(folded)
            folded_stripped = geminibrief._strip(folded)
            if folded_stripped != folded and folded_stripped not in views:
                views.append(folded_stripped)
        for view in views:
            self.safo = self.safo or geminibrief._has_safo_wrapper_word(view)
            self.gemini = self.gemini or "gemini" in geminibrief._strip_dot_gemini_paths(view)
            # each pattern runs only when its cheap precondition holds, so a long plain stream stays cheap
            if "\\" in view or "$'" in view or "printf" in view:
                self.conceal = self.conceal or geminibrief._has_concealing_escape(view)
                non_ws_ansi = any(
                    geminibrief._SAFE_ANSI_WS.fullmatch(m.group(0)) is None
                    for m in geminibrief._ANSI_ESCAPE.finditer(view)
                )
                if non_ws_ansi or (self.conceal and "printf" in view and re.search(r"printf\s+-v\b", view) is not None):
                    self.hit = True
            if geminibrief.has_route_hint(view) and geminibrief.broker_module_route(view.splitlines(), self._tick):
                self.hit = True  # the broker client module run directly (#299), like a paid word
            if not self.capped:
                if "=" in view:
                    self.assigned.update(m.group(1) for m in geminibrief._ASSIGNED.finditer(view))
                if "printf" in view:
                    self.assigned.update(m.group(1) for m in geminibrief._PRINTF_NAME.finditer(view))
                if "for" in view:
                    self.assigned.update(m.group(1) for m in geminibrief._LOOP_NAME.finditer(view))
                if "read" in view:
                    self.assigned.update(m.group(1) for m in geminibrief._READ_NAME.finditer(view))
                if "$" in view:
                    self.referenced.update(m.group(1) for m in geminibrief._REFERENCE.finditer(view))
                # the brief scan's own policy: more assigned names than it follows is unreadable, and so is a stream
                # with more referenced names than are remembered; never a silent stop
                if len(self.assigned) > geminibrief.MAX_VARIABLES or len(self.referenced) > MAX_REFERENCED:
                    self.capped = True
                    self.hit = True
            if "--" in view or "approve" in view or "{" in view:
                self.risk = (
                    self.risk or bool(geminibrief._RISK_OPTION.search(view)) or geminibrief._brace_word_risk(view)
                )
            if "$" in view:
                self.expansion = self.expansion or bool(geminibrief._DOLLAR.search(view))
                self.command_expansion = self.command_expansion or bool(_COMMAND_EXPANSION.search(view))
            if (
                geminibrief.PAID_CONFIG.search(view)
                or gemini.VENDOR_HOST in view
                or geminibrief.SDK.search(view)
                or (
                    ("base64" in view or "xxd" in view or "openssl" in view or "rev" in view or "printf" in view)
                    and (geminibrief.DECODE.search(view) and geminibrief.SINK_RE.search(view))
                )
            ):
                self.hit = True
        # the brief scan's flow rule, without lines: a name assigned anywhere and referenced anywhere, with the Gemini
        # surface (safo, gemini or escape-built words) named somewhere in the stream
        surface = self.safo or self.gemini or self.conceal
        # a Gemini option or action beside an expansion where a command word stands needs no named surface
        self.hit = (
            self.hit
            or (self.risk and (self.expansion or self.command_expansion))
            or (self.safo and self.gemini)
            or (surface and bool(self.assigned & self.referenced))
        )


def read_event(source: EventStream, until: float | None = None, run: Run | None = None) -> tuple[bytes, bool]:
    """(the event as read, whether it is over the cap). At most MAX_BYTES + 1 bytes are kept; EventTimeout when the
    event stalls for STDIN_TIMEOUT_SECONDS, or sooner at the monotonic time `until` (the guard's shared clock)."""
    deadline = time.monotonic() + STDIN_TIMEOUT_SECONDS if source.fd is not None else 0.0
    if until is not None and source.fd is not None:
        deadline = min(deadline, until)
    chunks: list[bytes] = []
    total = 0
    while total <= MAX_BYTES:
        try:
            chunk = source.read(min(65_536, MAX_BYTES + 1 - total), deadline)
        except TimeoutError:
            raise EventTimeout(b"".join(chunks)) from None
        if not chunk:
            break
        chunks.append(chunk)
        if run is not None:
            run.raw_prefix = (run.raw_prefix + chunk)[:4096]
        total += len(chunk)
    return b"".join(chunks), total > MAX_BYTES


def failsafe_configured_key(env: Mapping[str, str]) -> bool:
    """Read only a small configuration under a separate short wall-clock budget.

    Only missing optional files are harmless. Uncertain key requirements fail closed.
    """

    try:
        import yaml

        from safo.agentsfile import merge
        from safo.localfiles import agents_path, local_path
        from safo.schema import _safe_load

        def read() -> bool:
            ctx = LocalContext(io.StringIO(), env, dt.datetime.now(dt.UTC))
            args = cast("argparse.Namespace", SimpleNamespace(agents="", agents_local=""))

            def parse(path: Path, variable: str) -> dict[str, Any]:
                try:
                    text = bounded_read(path, 65_536).decode("utf-8")
                except FileNotFoundError:
                    if env.get(variable):
                        raise
                    return {}
                for event in yaml.parse(text):
                    if isinstance(event, yaml.events.AliasEvent) or (
                        isinstance(event, yaml.events.ScalarEvent) and event.value == "<<"
                    ):
                        raise ValueError("unsupported YAML")
                data = _safe_load(text, "agents file")
                if not isinstance(data, dict):
                    raise ValueError("invalid agents file")
                hooks = data.get("hooks", {})
                if not isinstance(hooks, dict) or hooks.get("approval_method", "token") not in (
                    "token",
                    "key",
                    "broker",
                ):
                    raise ValueError("invalid hooks configuration")
                return data

            base = parse(agents_path(ctx, args), "SAFO_AGENTS")
            local = parse(local_path(ctx, args), "SAFO_AGENTS_LOCAL")
            data = merge(base, local)
            return bool(data.get("hooks", {}).get("approval_method") in ("key", "broker"))

        done, result = run_bounded(read, FAILSAFE_CONFIG_SECONDS)
        return not done or result is not False
    except Exception:
        return True


def failsafe_deny(
    prefix: bytes, env: Mapping[str, str], *, parse_failure: bool = False, oversized: bool = False
) -> str | None:
    """An incomplete or malformed event cannot establish the tool identity."""
    try:
        floor, _ = dispatch_hooks.approval_policy()
        count = dispatch_hooks.enrolled_key_count()
        # Token approvals are advisory in warn mode. Key and broker enforcement are independent of mode.
        token_required = (oversized or parse_failure) and read_mode(env) == "block"
        if (
            not token_required
            and floor not in ("key", "broker", "invalid")
            and count == 0
            and not failsafe_configured_key(env)
        ):
            return None
    except Exception:
        return "the event cannot be checked against the approval gate"
    return "the event cannot be checked against the approval gate"


def oversize_gate(prefix: bytes, env: Mapping[str, str]) -> bool:
    """Compatibility predicate for the bounded event check."""
    return failsafe_deny(prefix, env, oversized=True) is not None


def scan_event(source: EventStream | None, prefix: bytes) -> str:
    """Check `prefix` and, for an oversized event (`source` given), the rest of the stream up to HARD_LIMIT_BYTES and
    DRAIN_SECONDS. Returns "marker", "clean" (the whole stream was scanned), "limit" (it is longer than the hard limit)
    or "slow" (it did not finish arriving, or could not be checked, in time)."""
    deadline = time.monotonic() + DRAIN_SECONDS
    scan = EventScan(deadline)
    total = len(prefix)
    try:
        for i in range(0, len(prefix), 65_536):
            scan.feed(prefix[i : i + 65_536])
            if scan.hit:
                return "marker"
        while source is not None:
            try:
                chunk = source.read(262_144, deadline)
            except Exception:
                # The cap was exceeded and the remaining bytes cannot be verified.
                return "slow"
            if not chunk:
                break
            total += len(chunk)
            if total > HARD_LIMIT_BYTES:
                return "limit"
            scan.feed(chunk)
            if scan.hit:
                return "marker"
    except TimeoutError:
        return "slow"
    return "marker" if scan.hit else "clean"


def event_input(ctx: LocalContext) -> dict[str, Any]:
    """The event as a mapping. Reads at most MAX_BYTES + 1 bytes and gives up after STDIN_TIMEOUT_SECONDS.

    A real descriptor is read with `select`, so a writer that never writes or never closes cannot hold the hook until
    the host kills it; a stream with no descriptor (a test's StringIO) is read in one bounded call.
    """
    raw, oversize = read_event(EventStream(ctx))
    if oversize:
        raise OversizeEvent(raw[:4096])
    payload = loads(raw)
    if not isinstance(payload, dict):
        raise ValueError("invalid event")
    return payload


def session_id(payload: dict[str, Any]) -> str:
    value = payload.get("session_id")
    if not isinstance(value, str) or not value or len(value) > 256 or any(ord(c) < 32 for c in value):
        raise ValueError("invalid session identity")
    return value


@dataclass
class Run:
    """What one guard run has done on the host's channel. `attempted` is set BEFORE the first byte of a decision is
    written: from then on nothing else is ever written there, whatever fails."""

    hard: float | None = None
    attempted: bool = False
    failed: bool = False  # the decision could not be delivered (write or flush failed)
    deny: bool = False  # the decision that was attempted was a denial
    decide_by: float | None = None  # the decision must be written by here (monotonic)
    wake_at: float = 0.0  # the watchdog does not fire before this: a key touch for an exemption may need the time
    limit: float | None = None  # no wait may end after here: the host timeout less LIMIT_MARGIN_SECONDS
    expired: bool = False  # decide_by had passed before the line was started: nothing written, nothing waited for
    overran: bool = False  # a bounded worker did not finish and was left running: leave as soon as the line is out
    raw_prefix: bytes = b""
    parsed_non_agent: bool = False  # only a fully parsed event can establish this
    capture_text: str = ""  # Bash command only; never copied from the environment
    capture_tool: str = ""
    capture_verdict: str = "allow"
    capture_rule: str = ""
    outage_note: str = ""
    breaker_session: str = ""
    breaker_own: bool = False
    breaker_soak: bool = False
    breaker_note: str = ""
    decision_lock: Any = field(default_factory=threading.Lock)
    decided: threading.Event = field(default_factory=threading.Event)
    watchdog_done: threading.Event | None = None  # set up only when the watchdog claims the line
    watchdog_code: int = EXIT_BLOCK


hard_exit: Callable[[int], None] = os._exit
"""How the guard process ENDS. `os._exit` stops every thread at once and runs no Python-level clean-up, so nothing that
is blocked in a call can ever resume and nothing can be started after it. Tests replace this name (the test suite's
conftest makes it a no-op that returns, so a pytest process is not killed)."""


def exit_code(run: Run) -> int:
    """0 normally. A decision that could not be delivered must not look like an allow: a denial then exits 2, which the
    host treats as a block; anything else exits 1, a non-blocking error."""
    if run.expired:  # no time was left to even try: a denial blocks by its exit code, anything else is let through
        return EXIT_BLOCK if run.deny else EXIT_OK
    if not run.failed:
        return EXIT_OK
    if run.deny:
        return EXIT_BLOCK
    return EXIT_NOT_DELIVERED if watchdog_potential(run) else EXIT_OK


def write_all(stream: Any, text: str) -> bool:
    """Write every character of `text`, however the stream chops it. A text stream's write() returns the number of
    characters taken: a short count is written again from where it stopped, and no progress (0, a negative or larger
    count, None or anything that is not an int) is a failure. Text streams only; the guard's output is one JSON line."""
    view = text
    while view:
        taken = stream.write(view)
        if not isinstance(taken, int) or isinstance(taken, bool) or not 0 < taken <= len(view):
            return False
        view = view[taken:]
    return True


class EmitResult(Enum):
    DELIVERED = auto()
    LOST_RACE = auto()
    FAILED = auto()

    def __bool__(self) -> bool:
        return self is EmitResult.DELIVERED


def emit(
    ctx: LocalContext, run: Run, data: dict[str, Any], *, watchdog_done: threading.Event | None = None
) -> EmitResult:
    """Write the whole line and flush it, in a worker thread that the main thread waits for until `decide_by` (and never
    past run.limit). A reader that never drains a full pipe cannot hold the decision past the host's timeout: at the
    deadline the line counts as undelivered, and the entry ends the process with the exit code of an undelivered
    decision (2 for a denial, which the host reads as a block; 1 otherwise). If `decide_by` has ALREADY passed there is
    no time to try: nothing is waited for or written (`run.expired`), and the exit code is 2 for a denial and 0
    otherwise (the allow is silent). A failed or short write is the same undelivered decision. After the first attempt
    nothing else is ever written, so a truncated line is never followed by a second object. The guard writes nothing to
    standard error on delivery failure only and never changes flags on a shared file description."""
    if (run.outage_note or run.breaker_note) and data.get("hookSpecificOutput", {}).get("permissionDecision") != "deny":
        hook = data.setdefault("hookSpecificOutput", {"hookEventName": "PreToolUse"})
        context = hook.get("additionalContext", "")
        for extra in (run.outage_note, run.breaker_note):
            if extra:
                context = f"{context} {extra}" if context else extra
        hook["additionalContext"] = context
    text = output.line(json.dumps(data)) + "\n"
    with run.decision_lock:
        if run.attempted or run.decided.is_set():
            return EmitResult.LOST_RACE
        run.watchdog_done = watchdog_done
        run.attempted = True
        run.deny = data.get("hookSpecificOutput", {}).get("permissionDecision") == "deny"
        run.decided.set()
    return EmitResult.DELIVERED if write_decision(ctx, run, text) else EmitResult.FAILED


def write_decision(ctx: LocalContext, run: Run, text: str) -> bool:
    """Write an already claimed decision with the existing deadline."""
    left = (run.decide_by - time.monotonic()) if run.decide_by is not None else APPEND_LOCK_TIMEOUT + 1.0
    if left <= 0:
        run.expired = True
        return False

    def write() -> bool:
        delivered = write_all(ctx.out, text)
        ctx.out.flush()
        return delivered

    try:
        done, delivered = run_bounded(write, left, run, overrun=False)
    except Exception:
        done, delivered = True, False
    if not done:
        run.failed = True  # the decision deadline passed: undelivered; the entry ends the process with its code
        return False
    if not delivered:
        run.failed = True
    return bool(delivered)


def diagnostic(
    ctx: LocalContext,
    code: str,
    event: str = "PreToolUse",
    run: Run | None = None,
    shown: str | None = None,
    deny: str = "",
    check_ms: int | None = None,
    extra_warning: str = "",
) -> None:
    """Fixed visible warning plus a bounded enum-only record; no exception text or input values. The warning is written
    first; the record is best effort (see emit_then_persist). `shown` replaces the enum in the visible line only."""
    run = run or Run()
    folder = state_dir(ctx.env)
    when = ctx.now.strftime("%Y-%m-%dT%H:%M:%S")
    if code in (
        SERVICE_DENIAL,
        EXEMPTION_DENIAL,
        BREAKER_RESET_DENIAL,
    ):  # a rule hit (#364): a denial in a healthy guard, not a degraded input error
        record = log_record(when, "deny", read_mode(ctx.env), None, False, "healthy", code)
        denial: dict[str, Any] = {
            "hookEventName": event,
            "additionalContext": json.dumps({"diagnostic": code}),
            "permissionDecision": "deny",
            "permissionDecisionReason": GEMINI_DENY_PREFIX + deny,
        }
        emit_then_persist(ctx, run, {"hookSpecificOutput": denial}, folder, record)
        return
    record = log_record(when, "error", read_mode(ctx.env), None, False, "degraded", code, check_ms)
    warning = warning_for(code, event)  # names the cause; a probe notice never reads like a guard denial
    if extra_warning:
        warning += " " + extra_warning
    data: dict[str, Any] = {
        "systemMessage": warning,
        "hookSpecificOutput": {
            "hookEventName": event,
            "additionalContext": warning + " " + json.dumps({"health": "degraded", "diagnostic": shown or code}),
        },
    }
    if deny:  # the Gemini rules deny even when the rest is degraded; the diagnostic stays in the same answer
        data["hookSpecificOutput"]["permissionDecision"] = "deny"
        data["hookSpecificOutput"]["permissionDecisionReason"] = GEMINI_DENY_PREFIX + deny
    emit_then_persist(ctx, run, data, folder, record)


def _record_denial_breaker_bounded(ctx: LocalContext, run: Run, decision: str, *, before_emit: bool = False) -> bool:
    """Persist one denialbreaker outcome under a tight bound.

    Returns True when recorded with diag == '', or (for enforce-mode deny only) when the fail-closed `.trip` latch
    is confirmed on disk. For enforce-mode allow/warn failures, still latches `.trip` fail-closed and returns False
    so the caller refuses the current call instead of allowing with stale breaker state.
    """
    if not run.breaker_session or run.breaker_own or decision not in denialbreaker.DECISIONS:
        return False
    db_folder = denialbreaker.state_folder(ctx.env)
    if db_folder is None:
        return False
    db_cfg = denialbreaker.parse_config(ctx.env)
    now_ts = ctx.now.timestamp()

    def write() -> str:
        return denialbreaker.record(db_folder, run.breaker_session, decision, db_cfg, now_ts, own=False)

    def latch() -> bool:
        trip_done, trip_ok = run_bounded(
            lambda: denialbreaker.trip_fail_closed(db_folder, run.breaker_session),
            min(denialbreaker.LOCK_SECONDS, 0.25),
            run,
            overrun=False,
        )
        return bool(trip_done and trip_ok)

    if before_emit:
        budget = min(io_budget(run), denialbreaker.LOCK_SECONDS)
        if budget <= 0:
            if db_cfg.mode == "enforce" and decision in ("deny", "allow", "warn"):
                with contextlib.suppress(Exception):
                    latched = latch()
                    return latched if decision == "deny" else False
            return False
        with contextlib.suppress(Exception):
            # overrun=True ensures a timed-out pre-emit worker suppresses post-emit after() (no duplicate write race).
            done, diag = run_bounded(write, budget, run, overrun=True)
            if done and diag == "":
                return True
            if (
                db_cfg.mode == "enforce"
                and decision in ("deny", "allow", "warn")
                and diag not in ("state-corrupt", "session-invalid")
            ):
                latched = latch()
                return latched if decision == "deny" else False
        return False
    with contextlib.suppress(Exception):
        diag = write()
        if diag == "":
            return True
        if (
            db_cfg.mode == "enforce"
            and decision in ("deny", "allow", "warn")
            and diag not in ("state-corrupt", "session-invalid")
        ):
            latched = denialbreaker.trip_fail_closed(db_folder, run.breaker_session)
            return latched if decision == "deny" else False
    return False


def emit_then_persist(
    ctx: LocalContext,
    run: Run,
    data: dict[str, Any] | None,
    folder: Path | None,
    record: dict[str, Any],
    clear_marker: Ident | None = None,
    claim: Path | None = None,
    refresh: Path | None = None,
    after_emit: Callable[[], None] | None = None,
) -> None:
    """The one tail of every guard path. The decision (`data`, or nothing to say) is written and flushed FIRST. If that
    fails nothing else is done; the caller turns it into the exit code. After the line is out:

    - if a pre-decision worker overran and was left running (`run.overran`), the process ENDS at once through hard_exit:
      nothing more is started, so the left-behind worker cannot resume and write anything;
    - otherwise the audit and decision writes (refresh the binding's age, clear the marker whose notice was in the
      line after a successful append, claim the probe notice, append the log, record a failed append) run in ONE worker
      that the main thread waits
      for only until just past the hard limit; if it is not done by then the process ENDS through hard_exit. A call
      that is blocked then can never resume, and none is started after the exit. The append waits no longer than the
      setting and never past `run.hard`. A failed or skipped append leaves a marker that the next guard run reports; it
      can never change or follow the line already written."""
    decision_val = record.get("decision")
    pre_recorded_breaker = False
    if (
        isinstance(decision_val, str)
        and decision_val in denialbreaker.DECISIONS
        and run.breaker_session
        and not run.breaker_own
        and not run.overran
    ):
        db_cfg_pre = denialbreaker.parse_config(ctx.env)
        if decision_val == "deny":
            # Persist denials before emitting stdout so a rapid next tool call cannot race ahead of the trip state.
            pre_recorded_breaker = _record_denial_breaker_bounded(ctx, run, "deny", before_emit=True)
            if (
                not pre_recorded_breaker
                and db_cfg_pre.mode == "enforce"
                and isinstance(data, dict)
                and isinstance(data.get("hookSpecificOutput"), dict)
                and data["hookSpecificOutput"].get("permissionDecision") == "deny"
            ):
                note_msg = (
                    "Denial circuit breaker: failed to persist denial in enforce mode; "
                    "fail-closed trip could not be persisted."
                )
                prev_reason = str(data["hookSpecificOutput"].get("permissionDecisionReason", "")).strip()
                data["hookSpecificOutput"]["permissionDecisionReason"] = (
                    f"{prev_reason} {note_msg}" if prev_reason else note_msg
                )
        elif decision_val in ("allow", "warn") and db_cfg_pre.mode == "enforce":
            pre_recorded_breaker = _record_denial_breaker_bounded(ctx, run, decision_val, before_emit=True)
            if not pre_recorded_breaker:
                _emit_breaker_denial(
                    ctx,
                    run,
                    f"Denial circuit breaker: failed to persist {decision_val} state in enforce mode; call refused.",
                )
                return
    if data is not None and not emit(ctx, run, data):
        return
    if run.overran:  # a worker was left running: no more work; the entry ends the process right away
        return
    delivered = data is not None

    def after() -> None:
        if refresh is not None:  # keep the binding out of the prune: a hint
            with contextlib.suppress(Exception):
                refresh_bound_repo(refresh)
        if delivered and claim is not None:  # the probe notice was in the delivered line
            with contextlib.suppress(Exception):
                claim_notice(claim)
        try:
            if folder is None:
                raise OSError("log unavailable")
            wait = APPEND_LOCK_TIMEOUT if run.hard is None else min(APPEND_LOCK_TIMEOUT, run.hard - time.monotonic())
            if wait < MIN_LOG_WAIT_SECONDS:
                raise TimeoutError("out of time")
            append_log(folder / guardlog.LOG_NAME, record, lock_timeout=wait)
            if delivered and clear_marker is not None:
                with contextlib.suppress(Exception):
                    clear_log_failure(folder, clear_marker)
        except Exception as exc:
            with contextlib.suppress(Exception):
                write_log_failed(folder, exc)
        if run.breaker_session and not run.breaker_own:
            with contextlib.suppress(Exception):
                db_folder = denialbreaker.state_folder(ctx.env)
                if db_folder is not None:
                    db_cfg = denialbreaker.parse_config(ctx.env)
                    now_ts = ctx.now.timestamp()
                    if run.breaker_soak:
                        denialbreaker.log_soak(db_folder, run.breaker_session, "would-trip", db_cfg, now_ts)
                    if (
                        not pre_recorded_breaker
                        and isinstance(decision_val, str)
                        and decision_val in denialbreaker.DECISIONS
                    ):
                        rec_diag = denialbreaker.record(
                            db_folder, run.breaker_session, decision_val, db_cfg, now_ts, own=False
                        )
                        if (
                            decision_val == "deny"
                            and db_cfg.mode == "enforce"
                            and rec_diag not in ("", "state-corrupt", "session-invalid")
                        ):
                            denialbreaker.trip_fail_closed(db_folder, run.breaker_session)
        if after_emit is not None:  # last and optional: the audit writes come first; this never changes the line
            with contextlib.suppress(Exception):
                after_emit()

    left = (run.hard - time.monotonic()) if run.hard is not None else APPEND_LOCK_TIMEOUT + 1.0
    with contextlib.suppress(Exception):
        run_bounded(after, max(0.0, left) + POST_GRACE_SECONDS, run, overrun=False)  # not done: the entry ends it


# -- the log-failed marker: opened relative to the state folder's descriptor, never by a second path lookup -----------


def marker_dir(folder: Path | None) -> int:
    """A descriptor for the state folder, checked on the descriptor itself: ours, and not writable by others."""
    if folder is None:
        raise OSError("no state folder")
    if not guardlog.trusted_dir(folder):
        raise PermissionError("state folder not trusted")
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise PermissionError("state folder not trusted")
    except BaseException:
        os.close(fd)
        raise
    return fd


def sane_marker(info: os.stat_result) -> bool:
    return stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o022


def marker_ident(info: os.stat_result) -> Ident:
    return (info.st_dev, info.st_ino, info.st_mode, info.st_mtime_ns, info.st_size)


def side_objects(dfd: int) -> list[str]:
    return [name for name in os.listdir(dfd) if name.startswith(SIDE_PREFIX)]


def prune_side_objects(dfd: int) -> None:
    """Clean up what earlier removals left aside, and only that: an object named exactly as remove_junk names them
    (pid, a random id), older than SIDE_PRUNE_AGE_SECONDS by ctime (a rename updates it, so an object a live run has
    just moved aside and is about to put back is never old), and either an empty directory or a regular file that is
    ours. Looked at with lstat only, never followed; links, FIFOs, other names and directories with content stay."""
    for name in side_objects(dfd):
        if not SIDE_NAME.fullmatch(name):
            continue
        with contextlib.suppress(OSError):
            info = os.lstat(name, dir_fd=dfd)
            if wall_clock() - info.st_ctime < SIDE_PRUNE_AGE_SECONDS:
                continue
            if stat.S_ISDIR(info.st_mode):
                os.rmdir(name, dir_fd=dfd)  # fails (and is kept) unless empty
            elif stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid():
                os.unlink(name, dir_fd=dfd)


def install_no_clobber(dfd: int, source: str, *, keep_on_failure: bool, follow_symlinks: bool = True) -> bool:
    """Give `source` the marker name WITHOUT overwriting anything: a hard link, then drop the source name. Any failure
    (the name is taken: EEXIST; the filesystem has no hard links: EPERM, EOPNOTSUPP, EXDEV, ENOSYS, ...) means it was
    not installed, and nothing else is tried: there is no rename fallback, because a rename would overwrite a newer
    marker. With `keep_on_failure` the source stays where it is (it is somebody's object); otherwise it is removed
    (it is this run's own temp file). True if installed."""
    try:
        os.link(source, LOG_FAILED_NAME, src_dir_fd=dfd, dst_dir_fd=dfd, follow_symlinks=follow_symlinks)
    except OSError:
        if not keep_on_failure:
            with contextlib.suppress(OSError):
                os.unlink(source, dir_fd=dfd)
        return False
    with contextlib.suppress(OSError):
        os.unlink(source, dir_fd=dfd)
    return True


def remove_junk(dfd: int, seen: Ident) -> bool:
    """Remove whatever sits at the marker name (a directory, FIFO, link or file) ONLY if it is what was observed, and
    return True ONLY if it really is gone.

    One look (lstat) compares it with `seen`. A match is then renamed to a unique side name inside the state folder
    (atomic: it moves whatever is at the name at that instant), and the MOVED object is looked at once more: only if it
    still has the observed identity is it deleted, by its side name, with rmdir or unlink chosen from that same lstat.
    If the deletion fails (a directory that is not empty) the object stays under its side name and the answer is
    False. At most MAX_SIDE_OBJECTS side objects are kept: empty ones are pruned first, and at the cap nothing more is
    moved aside (False). If something else was moved (a replacement slipped in between the look and the rename), it is
    put back with install_no_clobber; if it cannot be put back it stays under its side name. A non-matching object is
    never deleted. Remaining window: between the look and the rename a replacement is briefly moved aside, so a
    concurrent reader can miss a marker for a moment; the identity tuple is best effort (a recycled inode, or a
    coarse-timestamp filesystem, can repeat it). Both are inside the same-user residual (#61)."""
    side = f"{SIDE_PREFIX}{os.getpid()}-{os.urandom(6).hex()}"
    try:
        prune_side_objects(dfd)
        if len(side_objects(dfd)) >= MAX_SIDE_OBJECTS:
            return False
        if marker_ident(os.lstat(LOG_FAILED_NAME, dir_fd=dfd)) != seen:
            return False
        os.rename(LOG_FAILED_NAME, side, src_dir_fd=dfd, dst_dir_fd=dfd)
        moved = os.lstat(side, dir_fd=dfd)
    except OSError:
        return False
    if marker_ident(moved) != seen:
        install_no_clobber(dfd, side, keep_on_failure=True, follow_symlinks=False)
        return False
    try:
        if stat.S_ISDIR(moved.st_mode):
            os.rmdir(side, dir_fd=dfd)
        else:
            os.unlink(side, dir_fd=dfd)
    except OSError:
        return False
    return True


def marker_present(dfd: int) -> bool:
    try:
        return sane_marker(os.lstat(LOG_FAILED_NAME, dir_fd=dfd))
    except OSError:
        return False


def write_log_failed(folder: Path | None, error: Exception | None = None) -> bool:
    """Record a failure. The first install is an atomic rename of a fresh file (new token, new inode) over the marker,
    so every failure has its own identity and an older run's clear cannot erase it. The marker name itself is never
    opened for writing. If the rename fails because something (a directory) is in the way, only that observed blocker is
    removed, and only if that removal really happened is the install retried, and then with a hard link, which
    never overwrites: if a newer marker arrived meanwhile it wins, this run's temp file is dropped, and the failure
    counts as recorded because a marker exists. On a filesystem without hard links the retry cannot install: the
    failure is then not recorded (False) until the blocker is gone; the decision is unaffected."""
    if folder is not None:
        guardlog.ensure_dir(folder)  # a fresh install whose first append failed has no folder yet
    dfd = marker_dir(folder)
    try:
        for attempt in (0, 1):
            temp = f".{LOG_FAILED_NAME}.{os.urandom(6).hex()}"
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
            try:
                kind = type(error).__name__ if type(error).__module__ == "builtins" else "Exception"
                number = error.errno if isinstance(error, OSError) else None
                code = errno.errorcode.get(number, "unknown") if type(number) is int else "unknown"
                detail = f" {kind} {code}" if error is not None else ""
                os.write(fd, f"{os.getpid()} {os.urandom(8).hex()}{detail}\n".encode())
            finally:
                os.close(fd)
            if attempt:  # the retry never overwrites: a newer marker wins; no hard links: not recorded
                return install_no_clobber(dfd, temp, keep_on_failure=False) or marker_present(dfd)
            try:
                os.rename(temp, LOG_FAILED_NAME, src_dir_fd=dfd, dst_dir_fd=dfd)
                return True
            except OSError:
                with contextlib.suppress(OSError):
                    os.unlink(temp, dir_fd=dfd)
                try:
                    blocker = marker_ident(os.lstat(LOG_FAILED_NAME, dir_fd=dfd))
                except OSError:
                    continue  # nothing is in the way any more: try again
                if not remove_junk(dfd, blocker):
                    return marker_present(dfd)  # replaced meanwhile: leave whatever is there, do not rename over it
        return False
    finally:
        os.close(dfd)


def log_failure_pending(folder: Path | None, home: Path | None = None) -> tuple[str, Ident | None] | None:
    """READ-ONLY observation of the marker: (notice, identity) or None. A usable marker gives LOG_FAILED_NOTICE; junk at
    its name (directory, FIFO, link, foreign or loose-mode file) gives LOG_MARKER_UNUSABLE. The identity is what was
    observed (from the descriptor, for an opened file). Nothing is changed here, so a worker that is left running cannot
    change anything later: the caller clears or removes it AFTER the line that carries the notice is delivered, and
    only if it is still what was observed. The marker is same-user writable like the rest of the state: it can only add
    a notice, never grant anything."""
    try:
        dfd = marker_dir(folder)
    except OSError:
        return None
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        try:
            fd = os.open(LOG_FAILED_NAME, flags, dir_fd=dfd)
        except FileNotFoundError:
            return None
        except OSError:
            fd = -1  # a link, or something that cannot be opened: judged by lstat below
        try:
            info = os.fstat(fd) if fd >= 0 else os.lstat(LOG_FAILED_NAME, dir_fd=dfd)
            content = os.read(fd, 256).decode("ascii", errors="replace") if fd >= 0 and sane_marker(info) else ""
        except OSError:
            return None
        finally:
            if fd >= 0:
                os.close(fd)
        notice = LOG_FAILED_NOTICE if sane_marker(info) else LOG_MARKER_UNUSABLE
        match = re.fullmatch(r"[0-9]+ [0-9a-f]{16} ([A-Za-z]{1,40}) ([A-Z0-9]{1,20}|unknown)\n", content)
        if match and folder is not None:
            normalized = Path(os.path.normpath(folder))
            configured = Path(os.path.normpath(home)) if home is not None else None
            if configured is not None and configured.is_absolute() and normalized.is_relative_to(configured):
                relative = normalized.relative_to(configured)
                location = "~" if relative == Path(".") else f"~/{relative}"
            else:
                location = "/".join(normalized.parts[-2:]).lstrip("/")
            notice += f" ({match.group(1)}, {match.group(2)}; directory {location})"
        return notice, marker_ident(info)
    finally:
        os.close(dfd)


def clear_log_failure(folder: Path | None, seen: Ident) -> None:
    """Remove the marker (or the junk) only if it is still what was observed: a failure written since has another
    identity and stays for the next dispatch to report."""
    dfd = marker_dir(folder)
    try:
        remove_junk(dfd, seen)
    finally:
        os.close(dfd)


def run_bounded[T](
    work: Callable[[], T], timeout: float, run: Run | None = None, *, overrun: bool = True
) -> tuple[bool, T | None]:
    """Run `work()` in a daemon thread and wait at most `timeout` seconds. (True, result), or (False, None) when it did
    not finish: the thread is LEFT RUNNING (a thread cannot be cancelled) and `run.overran` is set, which makes the
    guard end the process through hard_exit as soon as its decision is out. An exception in `work` is re-raised. This
    is how the guard bounds filesystem calls that cannot be interrupted (a wedged mount, a kernel read).

    The invariant, true by construction because the guard is a short-lived process: nothing a left-behind thread does
    can matter after the process ends, and the process ends right after the decision is delivered. What a left-behind
    pre-decision worker can still do in the short time between the overrun and that exit is limited to probe and
    health caches (the re-probe's lock file, `.attempt` marker and saved probe state): hints that can change the
    NEXT dispatch's notice or health, never a verdict. A system call already entered at the moment of the exit may
    complete; nothing is started after it. With `run`, the wait is also clamped so that it never ends after run.limit
    (the host's timeout less a quarter second, from the process start); `overrun=False` leaves run.overran alone."""
    box: list[tuple[T | None, BaseException | None]] = []

    def target() -> None:
        try:
            box.append((work(), None))
        except BaseException as error:
            box.append((None, error))

    if run is not None and run.limit is not None:
        timeout = min(timeout, run.limit - time.monotonic())  # no wait ends after the limit, whoever asked for it
    worker = threading.Thread(target=target, daemon=True, name="safo-bounded")
    worker.start()
    worker.join(max(0.0, timeout))
    if worker.is_alive() or not box:
        if run is not None and overrun:
            run.overran = True
        return False, None
    value, error = box[0]
    if error is not None:
        raise error
    return True, value


@dataclass
class Seen:
    """What the notice I/O found: the first-notice flag, the marker (notice, identity), or that it was skipped."""

    first: bool = False
    marker: tuple[str, Ident | None] | None = None
    skipped: bool = False


def decision_margin(total: float) -> float:
    """How long before the host's timeout the decision must be out: a tenth of it, never under 2 s for a real timeout
    (the 20 s the installed settings give is 18 s; the former 10 s was 8 s), and never more than 40% of a very small
    scaled one."""
    return min(max(2.0, 0.1 * total), 0.4 * total)


_installed_timeout: int | None = None  # what the installed entry declares, set for the life of one guard run


def budget_total() -> float:
    """The hook's whole budget in seconds: GUARD_TIMEOUT_SECONDS, or less when the installed entry declares less (an
    old 10 s entry). Every deadline of a guard run is measured from this, never from the constant alone."""
    total = float(GUARD_TIMEOUT_SECONDS)
    return total if _installed_timeout is None else min(float(_installed_timeout), total)


def limit_point(begun: float) -> float:
    """No wait of the guard ends after this: the host's timeout less LIMIT_MARGIN_SECONDS, from the process start."""
    return begun + budget_total() - LIMIT_MARGIN_SECONDS


def touch_point(begun: float) -> float:
    """The latest a key touch for a one-shot exemption may end: TOUCH_TAIL_SECONDS before decide_by (20 s host timeout:
    17 s from the process start). The decision is written by decide_by or not at all (a denial then becomes an exit
    2 with nothing written), so a touch must end before it; the signature check after it takes a few milliseconds."""
    return budget_points(begun)[1] - TOUCH_TAIL_SECONDS


def budget_points(begun: float) -> tuple[float, float, float]:
    """(deadline, decide_by, hard), all monotonic and all measured from `begun`, the START OF THE PROCESS.

    - decide_by: the decision is written by here: total - decision_margin(total) (10 s host timeout: 8 s);
    - deadline: lookups, the re-probe and the other pre-decision work stop here, one reserve earlier: decide_by - 1 s
      (a tenth of a small budget) is left to compute and write the line (10 s: 7 s);
    - hard: the post-delivery work (log, markers) is waited for until here: total - 1 s (10 s: 9 s), plus
      POST_GRACE_SECONDS, which is still before the host's timeout."""
    total = budget_total()
    decide_by = begun + total - decision_margin(total)
    return decide_by - min(1.0, 0.1 * total), decide_by, begun + total - LOG_MARGIN_SECONDS


def pre_decision_wait(wanted: float, floor: float, run: Run) -> float:
    """How long a pre-decision wait may last: `wanted`, but not under `floor` while the decision is still due, and
    NOTHING once decide_by has passed (no minimum wait holds a computed denial back; it is an exit 2 at once)."""
    if run.decide_by is None:
        return max(floor, wanted)
    left = run.decide_by - time.monotonic()
    return 0.0 if left <= 0 else min(max(floor, wanted), left)


def io_budget(run: Run) -> float:
    """How long one batch of state-folder work may hold the hook: at most NOTICE_IO_CAP_SECONDS, at least
    NOTICE_IO_MIN_SECONDS while the decision is still due, and 0 once decide_by has passed."""
    limit = run.decide_by if run.decide_by is not None else time.monotonic() + NOTICE_IO_CAP_SECONDS + 0.5
    return pre_decision_wait(min(NOTICE_IO_CAP_SECONDS, limit - time.monotonic() - 0.5), NOTICE_IO_MIN_SECONDS, run)


def read_mode_bounded(ctx: LocalContext, run: Run) -> tuple[str, str]:
    """(mode, state) with the mode-file read under a bound. If it does not finish, the mode is unknown. The documented
    fallback for an unreadable mode file is warn, and warn would let a violation of an explicit rule through as a
    warning; so for a TIMEOUT the verdict is computed in BLOCK mode (fail closed on a slow mode file), and the line says
    so with MODE_SLOW_NOTICE."""
    done, got = run_bounded(lambda: mode_health(ctx.env), io_budget(run), run)
    return got if done and got is not None else ("block", "slow")


def bounded_reprobe(
    doc: AgentsFile, path: Path, now: float, timeout: float, deadline: float, run: Run
) -> tuple[dict[str, Any] | None, bool]:
    """The re-probe (its lock, its .attempt marker, the probe, the save of the state) under one bound: the probe's own
    total (twice the per-request time plus its slack) plus a file-work allowance, and never past the deadline.
    (state or None, slow): slow is True when the batch did not finish; its worker is left running and the process
    ends right after the decision is out (see run_bounded)."""
    budget = pre_decision_wait(
        min(2 * timeout + REPROBE_SLACK_SECONDS + NOTICE_IO_CAP_SECONDS, deadline - time.monotonic()),
        NOTICE_IO_MIN_SECONDS,
        run,
    )
    done, fresh = run_bounded(lambda: reprobe(doc, path, now, timeout), budget, run)
    return (fresh if done else None), not done


def read_notices(folder: Path | None, path: Path | None, wants_first: bool, run: Run, home: Path | None = None) -> Seen:
    """The two state-folder operations that sit between a computed decision and its emit, under a bound: the
    first-notice flag (only when the probe is not healthy) and the marker inspection. Neither may hold a deny back
    past NOTICE_IO_CAP_SECONDS (and not past the hard limit; nothing at all once decide_by has passed). If they do
    not finish they are skipped: the decision goes out without those notices, with NOTICES_SKIPPED in the line, and the
    flag and the marker are left as they were."""
    budget = io_budget(run)

    def work() -> Seen:
        first = bool(wants_first and (path is None or notice_unclaimed(path)))
        return Seen(first, log_failure_pending(folder, home))

    done, result = run_bounded(work, budget, run)
    return result if done and result is not None else Seen(skipped=True)


def load_config(ctx: LocalContext, args: argparse.Namespace, deadline: float, run: Run) -> AgentsFile:
    """Load agents.yaml under a wall-clock bound (see run_bounded): the load is joined for the time left (at least
    CONFIG_MIN_WAIT_SECONDS) and LEFT RUNNING if it is still going; the guard goes on without a configuration. The
    limit: a load left running keeps its blocked read until the process ends (it only reads). The realistic cause is a
    wedged filesystem or kernel read: the production reader opens with O_NONBLOCK and refuses a non-regular file, so a
    planted FIFO is rejected at once and does not reach this timeout."""
    done, doc = run_bounded(
        lambda: load_agents_for(ctx, args), max(CONFIG_MIN_WAIT_SECONDS, deadline - time.monotonic()), run
    )
    if not done or doc is None:
        raise TimeoutError("configuration load exceeded the budget")
    return doc


class ApprovalUnavailable(Exception):
    """An approval check could not be completed."""


HOST_CLIENT_FLAG = "--host-client"


def payload_client(payload: Mapping[str, Any], host_client: str | None = None) -> str:
    """The antigravity-cli client only when the trusted shim passed `--host-client antigravity-cli` on the guard's own
    command line (`host_client` is that parsed flag value).

    Neither the environment nor the JSON payload can select it: a `safo_client` key on stdin and an environment variable
    are both attacker-reachable, so a Claude Code payload can never turn on the Gemini aliases. Anything else is
    Claude Code."""
    del payload
    return dispatch_hooks.ANTIGRAVITY_CLIENT if host_client == dispatch_hooks.ANTIGRAVITY_CLIENT else "claude-code"


def approval_may_be_required(tool_input: dict[str, Any], doc: AgentsFile | None, client: str = "claude-code") -> bool:
    if client == dispatch_hooks.ANTIGRAVITY_CLIENT and "extra_models" in tool_input:
        # A missing configuration or timed-out check cannot clear inner model approvals.
        return True
    try:
        policy = dispatch_hooks.approval_policy()
    except Exception:
        policy = ("invalid", frozenset())
    return dispatch_hooks.potentially_gated(tool_input, doc, policy, client)


def load_or_degrade(
    ctx: LocalContext,
    args: argparse.Namespace,
    deadline: float,
    run: Run,
    tool_input: dict[str, Any] | None = None,
    client: str = "claude-code",
) -> AgentsFile | None:
    """The configuration, or None after the visible degraded allow: every rule else is off without a configuration.
    The Gemini rules need nothing from agents.yaml, so a brief that violates them is still denied."""
    try:
        return load_config(ctx, args, deadline, run)
    except TimeoutError:
        timed_out = True
        # On a legacy 10 s budget the loader and watchdog both wake at 7 s. A wedged
        # Agent load must get the same denial even if the loader's join returns first.
        if tool_input is not None and run.overran:
            emit(ctx, run, watchdog_denial())
            return None
    except Exception:
        timed_out = False
    if tool_input is not None and approval_may_be_required(tool_input, None, client):
        raise ApprovalUnavailable from None
    reasons = (
        gemini_reasons(ctx, tool_input, time.monotonic() + ISOLATED_CHECK_SECONDS if timed_out else deadline)
        if tool_input is not None
        else ""
    )
    if reasons:
        raise GeminiEventDeny("config", reasons)
    if timed_out:
        diagnostic(ctx, "timeout", run=run, shown=CONFIG_TIMEOUT_NOTICE)
    else:
        diagnostic(ctx, "config", run=run)
    return None


def finish(
    ctx: LocalContext,
    run: Run,
    folder: Path | None,
    out_text: str,
    notices: list[tuple[str, str]],
    record: dict[str, Any],
    note: str = "",
    clear: Ident | None = None,
    claim: Path | None = None,
    refresh: Path | None = None,
    after_emit: Callable[[], None] | None = None,
) -> None:
    """The shared tail of the Agent and Bash paths: build the one line (the decision plus every applicable notice, in
    priority order) and hand it to emit_then_persist. `notices` are (visible text, log code)."""
    data: dict[str, Any] = json.loads(out_text) if out_text else {"hookSpecificOutput": {"hookEventName": "PreToolUse"}}
    if notices:
        # Keep any rule denial. A persistence failure cannot erase a computed denial.
        data["systemMessage"] = WARNING + (" " + data.get("systemMessage", "") if out_text else "")
        shown = "; ".join(text for text, _ in notices)
        data["hookSpecificOutput"]["additionalContext"] = (
            WARNING + " " + json.dumps({"health": "degraded", "diagnostic": shown})
        )
    if note:
        context = data["hookSpecificOutput"].get("additionalContext")
        data["hookSpecificOutput"]["additionalContext"] = f"{context} {note}" if context else note
    emit_then_persist(
        ctx,
        run,
        data if out_text or notices or note or run.outage_note or run.breaker_note else None,
        folder,
        record,
        clear,
        claim,
        refresh,
        after_emit,
    )


GLOBAL_VALUE_OPTIONS = ("--board", "--gh-user")  # the top-level options that take the next word as their value
# argparse's top-level commands, kept static so the guard path never imports or enumerates modes (a stalled import
# would hold the process before the deadline is armed). Keep in step with the mode registration in safo.modes: a test
# compares this tuple with load_all().
TOP_LEVEL_COMMANDS = (
    "agents-status",
    "agy-sync",
    "approve",
    "audit",
    "bootstrap",
    "budgets",
    "card",
    "context-index",
    "digest",
    "dispatch-check",
    "doctor",
    "exempt",
    "gemini",
    "handoff",
    "hooks",
    "idlealarm",
    "kind",
    "kvm-stage",
    "lead-curve",
    "local",
    "merge",
    "merge-queue",
    "outcome",
    "overflow",
    "profiles",
    "protection",
    "query",
    "ratebudget",
    "ready",
    "reconcile",
    "registry",
    "repo",
    "revert-proof",
    "route",
    "routing-selftest",
    "spend",
    "spend-post",
    "status",
    "sync",
    "tools",
    "trace",
    "usage",
    "validate",
    "worktree",
    "write-surface",
)
HOOKS_SUBCOMMANDS = (
    "key-gate-active",
    "install",
    "probe",
    "stop",
    "mode",
    "status",
    "breaker-reset",
)  # what argparse serves under `hooks` besides the guard


def hooks_tail(argv: Sequence[str]) -> list[str] | None:
    """The words after the `hooks` subcommand, found by POSITION: skip the leading global options (a flag, `--board V`,
    `--gh-user V`, `--opt=V`, an unambiguous abbreviation of either), and the first word that is not an option must be
    `hooks`. None when it is any other word (an option VALUE such as `install --agents guard` can therefore never
    match) or when there is none."""
    words = list(argv)
    index = 0
    while index < len(words):
        word = words[index]
        if not word.startswith("-") or word == "-":
            return words[index + 1 :] if word == "hooks" else None
        takes = "=" not in word and len(word) > 2 and any(opt.startswith(word) for opt in GLOBAL_VALUE_OPTIONS)
        index += 2 if takes else 1
    return None


def hook_event(argv: Sequence[str] | None) -> str | None:
    """The host event an argparse command line serves (`hooks probe`: SessionStart, `hooks guard`: PreToolUse,
    `hooks stop`: Stop), by position, else None. A near miss is NOT an event here: a person typing `hooks gua` at a
    terminal keeps argparse's usage error (the real entry sends a near miss to the guard only when no terminal is
    attached; see guard_words)."""
    tail = hooks_tail(argv or [])
    if tail and tail[0] in ("probe", "guard", "stop"):
        return {"probe": "SessionStart", "guard": "PreToolUse", "stop": "Stop"}[tail[0]]
    return None


def encodable(word: str) -> bool:
    """False for a word that is empty or holds a lone surrogate (what a non-UTF-8 byte in argv becomes on Unix)."""
    try:
        word.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return bool(word)


def corrupted_guard_words(argv: Sequence[str]) -> list[str] | None:
    """The lenient second choice, used only when the exact position parse did not recognise the line. Walk the leading
    global options as hooks_tail does; the first word that is not an option is W. Two shapes are a corrupted guard line:
    (1) W is empty or not valid UTF-8 (a damaged word in front of the command): the first LATER `hooks` word followed
    by `guard` or by any word that is not one of argparse's hooks subcommands, `-h` or `--help` (and not the end of the
    line) is the guard; (2) a value option took `hooks` as its value (`--board hooks guard`: the value was lost) and W
    is `guard` or any other word that is not an argparse top-level command nor a hooks subcommand, `-h` or `--help`. Any
    other W (`install hooks guard`, a known command, `--gh-user hooks validate hooks guard`) is argparse's. Returns the
    words handed to the hand-parser (["?", ...] when the guard word itself is damaged), else None."""
    words = list(argv)
    index = 0
    ate_hooks = False
    while index < len(words):
        word = words[index]
        if not word.startswith("-") or word == "-":
            break
        takes = "=" not in word and len(word) > 2 and any(opt.startswith(word) for opt in GLOBAL_VALUE_OPTIONS)
        if takes and index + 1 < len(words) and words[index + 1] == "hooks":
            ate_hooks = True
        index += 2 if takes else 1
    if index >= len(words):
        return None
    first = words[index]
    spare = (*HOOKS_SUBCOMMANDS, "-h", "--help")
    if not encodable(first):
        for later in range(index + 1, len(words) - 1):
            if words[later] == "hooks" and words[later + 1] not in spare:
                after = words[later + 1 :]
                return after[1:] if after[0] == "guard" else ["?", *after[1:]]
        return None
    if ate_hooks and first not in spare and (first == "guard" or first not in TOP_LEVEL_COMMANDS):
        rest = words[index + 1 :]
        return rest if first == "guard" else ["?", *rest]
    return None


def guard_words(argv: Sequence[str]) -> list[str] | None:
    """LEGACY routing, frozen: it serves the `safo hooks guard ...` lines that earlier installs wrote into settings.json
    and is not to be extended. The installer now writes the guard's own entry point (`safo-guard`, see safo.guard),
    which never parses subcommands, and re-installing migrates an old line to it. Keep this behavior exactly as it is.

    None when the command line is not the guard's. Otherwise the words the hand-parser judges. The decision is made
    by position, never by membership: after the leading global options the first word is `hooks`, and what follows it
    is either exactly `guard` (the words after it are returned) or a word that is NOT one of argparse's own hooks
    subcommands (install, probe, mode, status), `-h` or `--help`: a near miss (`gua`, `--guard`, `guard=x`, a non-UTF-8
    word) can only be a corrupted guard line, so it gets the guard's verdict path too (["?", the words after it], which
    guard_argv refuses and guard_command salvages the explicit paths from) and never argparse's usage-to-stderr and
    exit 2. Anything before `hooks` (global options, --help, --version) is dropped: the guard runs, and argparse never
    does. `hooks install --agents guard` and every other subcommand line go to argparse as before.

    Bare `hooks`, `hooks -h` and `hooks --help` are argparse's too, in every mode: asking for help gets help. The
    limit: a truncated installed line that is reduced to bare `hooks` is not treated as guard-shaped (the installer
    always writes `hooks guard ...`). `-- hooks guard` (the `--` terminator) is deliberately still the guard: it is
    skipped like any other leading flag, the conservative route.

    When the exact position parse does not recognise the line (a damaged or empty word in front, or an option that lost
    its value and took `hooks` for it) the lenient scan corrupted_guard_words gets a second look, so corruption in front
    of a real `hooks guard` never falls through to argparse."""
    tail = hooks_tail(argv)
    if tail is None:
        return corrupted_guard_words(argv)
    if not tail or tail[0] in (*HOOKS_SUBCOMMANDS, "-h", "--help"):
        return None
    if tail[0] == "guard":
        return tail[1:]
    return ["?", *tail[1:]]


PROBE_USAGE = (
    "safo hooks probe is the SessionStart hook: Claude Code pipes the event (JSON) to it on standard input. "
    "Run by hand there is no payload to read, so nothing was probed. Try: "
    'echo \'{"session_id": "test"}\' | safo hooks probe'
)


def terminal_without_event(ctx: LocalContext) -> bool:
    """True when standard input is a terminal and no event arrives on it within a moment: a person ran the command.

    A terminal alone proves nothing (a wrapper may give the hook a pty and write the event to it), so a terminal gets a
    short wait first, and anything that does arrive is read as an event. A stream that cannot answer (no isatty, a
    closed one, no descriptor) is read as before.
    """
    stream = ctx.stdin if ctx.stdin is not None else sys.stdin
    try:
        if not stream.isatty():
            return False
        fd = stream.fileno()
    except (AttributeError, OSError, ValueError):
        return False
    try:
        return not select.select([fd], [], [], TERMINAL_WAIT_SECONDS)[0]
    except (OSError, ValueError):
        return False


def _bounded_probe_notice(work: Callable[[], str], *, on_error: str = "") -> str:
    """Run an optional SessionStart notice lookup under a short wall-clock bound.

    A stalled filesystem or mount times out cleanly and returns empty string instead of blocking SessionStart.
    """
    try:
        done, result = run_bounded(work, PROBE_NOTICE_TIMEOUT_SECONDS)
    except Exception:
        return on_error
    if not done or result is None:
        return ""
    return result


def run_probe(ctx: LocalContext, args: argparse.Namespace) -> int:
    if terminal_without_event(ctx):
        ctx.say(PROBE_USAGE)  # a usage line, not a fault: no log entry, so it cannot count toward degraded health
        return EXIT_OK
    code = "input-parse"
    start_warning = ""
    try:
        payload = event_input(ctx)
        session = session_id(payload)
        # Record the start even if configuration or probing later fails. Keep a single host response.
        try:
            from safo import contextrot

            contextrot.record_start(ctx, payload)
        except Exception:
            start_warning = "SAFO context tracking degraded: could not record the session start."
        code = "config"
        doc = load_agents_for(ctx, args)
        code = "probe"
        started = time.monotonic()
        results = probe_all(doc)
        # Completion time, even when the injected test clock is fixed; no start-time stamp.
        state = probe_state(results, ctx.now.timestamp() + time.monotonic() - started)
        folder = state_dir(ctx.env)
        if folder is None:
            raise OSError("state unavailable")
        code = "state-write"
        path = state_path(folder, session, doc)
        save_state(path, state)
        cwd = payload.get("cwd")
        found = None
        if isinstance(cwd, str):
            found = ctx.repo_lookup(cwd) if ctx.repo_lookup else tracking.cwd_repo(ctx.run, ctx.env, cwd)
        binding_path = session_repo_path(folder, session)
        # Child startup events may read an existing root binding, but cannot create one.
        source = payload.get("source") if payload.get("agent_id") is None else None
        bound = bind_repo(binding_path, found, source)
        if bound == "changed":
            code = "repo-changed"
            raise ValueError("the session's repository changed after it was bound")
        # A missing binding is an expected fail-closed state on resume/compact,
        # even when exemptions are configured. The guard grants none while unbound.
        code = "state-write"
        prune_state(folder, ctx.now.timestamp())
        runner_state, runner_backends = probe_runner_detail(ctx.env)

        def _kvm_notice() -> str:
            from safo import kvm_stage

            # No state_file/images_root override passed: session_reminder always checks canonical owner state first.
            return kvm_stage.session_reminder(ctx.env)

        kvm_reminder = _bounded_probe_notice(
            _kvm_notice,
            on_error="KVM staging: MISMATCH (probe check failed) -- inspect 'safo kvm-stage status'.",
        )

        def _allowlist_notice() -> str:
            from safo import agysync

            return agysync.missing_allowlist_notice(
                agysync.default_settings_path(ctx.home),
                doc.hooks.tracking_repos,
                ctx.home,
            )

        allowlist_notice = _bounded_probe_notice(_allowlist_notice)
        heavy_notice = _bounded_probe_notice(
            lambda: heavy_mode_notice(ctx.env),
            on_error="Heavy-work config: MISMATCH (check failed to run) -- inspect 'safo doctor'.",
        )
        message = session_message(
            doc,
            state,
            runner_state,
            runner_backends,
            kvm_reminder=kvm_reminder,
            allowlist_notice=allowlist_notice,
            bound_repo=read_bound_repo(binding_path, refresh=False),
            heavy_notice=heavy_notice,
        )
        if start_warning:
            response = json.loads(session_output(f"{message} {start_warning}"))
            response["systemMessage"] = start_warning
            ctx.say(json.dumps(response))
        else:
            ctx.say(session_output(message))
    except OversizeEvent:
        diagnostic(ctx, "input-oversize", "SessionStart", extra_warning=start_warning)
    except TimeoutError:
        diagnostic(ctx, "timeout" if code == "input-parse" else code, "SessionStart", extra_warning=start_warning)
    except Exception:
        diagnostic(ctx, code, "SessionStart", extra_warning=start_warning)
    return EXIT_OK


def private_terms_provider() -> tuple[re.Pattern[str], ...]:
    """The guard reads the private terms the way the wrapper does: the fixed config's setting and the one strict loader.
    Called only when a brief names a Gemini step; any failure to load blocks that step."""
    loc = gemini.fixed_locations()
    return gemini.load_private_terms(gemini.load_config(loc.config, loc.home).private_terms, loc.terms)


def dispatch_private_terms_provider() -> tuple[re.Pattern[str], ...]:
    """Load configured private terms for non-Gemini dispatches; fail closed on any unreadable or malformed file."""
    loc = gemini.fixed_locations()
    for ancestor in (loc.config.parent, loc.config.parent.parent):
        if ancestor.is_symlink():
            raise ConfigError("private-terms config directory cannot be a symlink")
    try:
        os.lstat(loc.config)
    except FileNotFoundError:
        try:
            os.lstat(loc.terms)
        except FileNotFoundError:
            return ()
        return gemini.load_private_terms("default", loc.terms)
    return gemini.load_private_terms(gemini.load_config(loc.config, loc.home).private_terms, loc.terms)


def approval_checker(ctx: LocalContext) -> ApprovalCheck | None:
    """What the guard is given for a paid Gemini step: a refusal, always (#287). The paid path exists only through the
    broker client (`safo gemini paid`), which needs a person's touch on a security key at a terminal, so no brief can
    carry a paid step and no approval record is looked up."""
    return gemini.PaidOnlyThroughBroker()


_TOO_LARGE = (
    "rule gemini-material: the dispatch event is too large to check (over 8 MiB), so it is denied; "
    "shorten the brief or remove the Gemini step"
)
_UNVERIFIABLE = (
    "rule gemini-material: the dispatch event is too large or incomplete to check, so it is denied; "
    "shorten the brief or remove the Gemini step"
)
_UNREADABLE = (
    "rule gemini-material: the dispatch event could not be read (too large, not valid JSON or not complete) and it "
    "names Gemini, so it is denied; shorten the brief or remove the Gemini step"
)


GEMINI_DENY_PREFIX = "guard hook: "  # no tool name in it, so a quoted denial names nothing a detector reads
GEMINI_CHECK_FAILED = "rule gemini-paid: the Gemini check failed, so the brief is blocked"

SHELL_DENIAL = (
    "rule gemini-material: this shell command names {}, so it is denied; call Gemini only through the wrapper; "
    "for issue or PR text, use --body-file or a single-quoted body; see docs/gemini.md"
)


def gemini_reasons(ctx: LocalContext, tool_input: dict[str, Any], deadline: float) -> str:
    """The Gemini rules' findings for a brief as one string, "" when it is clean. Any failure of the check blocks."""
    prompt = tool_input.get("prompt")
    try:
        from safo.geminibrief import findings  # deferred: it loads the Gemini mode, which the entry must not at import

        found = findings(
            prompt if isinstance(prompt, str) else "",
            approval_checker(ctx),
            private_terms_provider,
            deadline,
            prose=True,  # #1059: an Agent prompt is text, never run; only a Bash command is executed
        )
    except Exception:
        return GEMINI_CHECK_FAILED
    return "; ".join(f"rule {rule}: {why}" for rule, why in found)


def shell_check_seconds() -> float:
    """The time the shell check may run (#615): SHELL_CHECK_FLOOR_SECONDS, scaled up by the one-minute load average per
    core when the machine is busier than one runnable task per core, never above SHELL_CHECK_CAP_SECONDS. A load that
    cannot be read, or is not a finite number, gives the floor. Exceeding it is still the fail-closed denial.

    The tradeoff: a busy machine slows the check itself, so a fixed budget turned load into denials; a longer budget
    trades some added latency on a clean command (bounded by the cap) for fewer false denials."""
    try:
        load = float(os.getloadavg()[0])
        cores = max(1, os.cpu_count() or 1)
    except (OSError, ValueError, AttributeError):
        return SHELL_CHECK_FLOOR_SECONDS
    if math.isnan(load) or load <= 0:
        return SHELL_CHECK_FLOOR_SECONDS
    return min(SHELL_CHECK_CAP_SECONDS, max(SHELL_CHECK_FLOOR_SECONDS, SHELL_CHECK_FLOOR_SECONDS * load / cores))


def shell_vendor_check(payload: dict[str, Any], limit: float | None = None) -> None:
    """Deny a Bash command that goes straight to the vendor API or its key (#209): a cheap, fail-closed speed bump,
    not a sandbox. There is no exemption. The denial names the
    rule and the phrase class and never the command. An event without a usable command is left to the lead-wait rule,
    which refuses it as before."""
    tool_input = payload.get("tool_input")
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not isinstance(command, str) or payload.get("hook_event_name") != "PreToolUse":
        return
    from safo import geminibrief  # deferred: it loads the Gemini mode, which the entry must not at import

    # its own short budget, like the isolated Gemini check, so a late guard deadline never denies a clean command
    started = time.monotonic()
    # The load-aware budget never exceeds what is left of the hook's own: `limit` is the guard's pre-decision deadline,
    # and with none left the command is denied at once, unchecked (fail closed), so the decision is still written.
    until = started + shell_check_seconds() if limit is None else min(started + shell_check_seconds(), limit)
    try:
        found = geminibrief.SHELL_UNVERIFIED if until <= started else geminibrief.shell_command_class(command, until)
    except Exception:  # fail closed: any error in the check is "could not be checked"; no exception text is kept
        found = geminibrief.SHELL_UNVERIFIED
    if found:
        # a rule hit is a denial of its own (#364); a command that could not be checked stays a degraded error, now
        # with its own code and how long the check ran (#615)
        if found == geminibrief.SHELL_UNVERIFIED:
            ms = min(CHECK_MS_CAP, max(0, int((time.monotonic() - started) * 1000)))
            raise GeminiEventDeny("input-shell", SHELL_DENIAL.format(found), ms)
        raise GeminiEventDeny(SERVICE_DENIAL, SHELL_DENIAL.format(found))


def outage_reminder(state: dict[str, Any] | None, max_age: int, now: float) -> str:
    """Remind on each call only while a fresh probe confirms an outage."""
    if state is None or state_health(state, max_age, now) != "healthy" or state["reachable"]:
        return ""
    age = int(now - state["ts"])
    return (
        f"Local LLM: NOT SEEN (state {age} seconds old). Tell the owner before troubleshooting or a workaround; "
        'ask "Yes, No, Try again, Troubleshoot" and wait for the answer.'
    )


def quiet_outage_reminder(
    ctx: LocalContext, args: argparse.Namespace, payload: dict[str, Any], deadline: float, run: Run
) -> str:
    """Return a reminder only when the optional reads confirm a fresh outage."""

    def lookup() -> str:
        folder = state_dir(ctx.env)
        if folder is None:
            return ""
        doc = load_agents_for(ctx, args)
        if doc is None:
            return ""
        path = state_path(folder, session_id(payload), doc)
        state = read_state(path)
        return outage_reminder(state, doc.hooks.max_state_age_seconds, ctx.now.timestamp())

    remaining = deadline - time.monotonic()
    budget = min(OUTAGE_REMINDER_BUDGET_SECONDS, max(0.0, remaining) / 3)
    if budget <= 0 or remaining - budget < 0.1:
        return ""
    try:
        done, note = run_bounded(lookup, budget, run)
        return note if done and note is not None else ""
    except Exception:
        return ""


def refuse_exemption_write(ctx: LocalContext, payload: dict[str, Any]) -> None:
    """Deny a tool call that would change the owner's exemptions file (#1084). Defense in depth only: an exemption
    counts only when an enrolled key signed it (a touch the owner makes), so a failure of this check allows the call."""
    if payload.get("tool_name") not in (BASH_TOOL, "Edit", "Write", "MultiEdit", "NotebookEdit"):
        return
    try:
        from safo import exemptions  # deferred: nothing is loaded for a call this does not concern

        refused = exemptions.writes_exemptions(payload, ctx.env)
    except Exception:
        return
    if refused:
        raise GeminiEventDeny(EXEMPTION_DENIAL, exemptions.FILE_WRITE_DENIAL)


def refuse_oversized_exemption_write(ctx: LocalContext, raw: bytes) -> None:
    """An event over the size cap that is a Bash call naming the owner's exemptions files is denied, not let through on
    the degraded path. Same defense in depth as `refuse_exemption_write`: its own failure allows the call."""
    if len(raw) <= MAX_BYTES:
        return
    try:
        from safo import exemptions

        refused = exemptions.oversized_event_refusal(raw, ctx.env)
    except Exception:
        return
    if refused:
        raise GeminiEventDeny(EXEMPTION_DENIAL, refused)


def apply_exemptions(
    ctx: LocalContext,
    tool_input: dict[str, Any],
    verdict: Any,
    decide_by: float,
    touch_by: float | None = None,
    run: Run | None = None,
) -> tuple[Any, tuple[str, ...], list[tuple[str, str]]]:
    """The verdict less the rules an owner-signed exemption covers, the rules it covered, and the notices (text, code).
    Any failure leaves the verdict as it was and says so: an exemption can only remove a finding, never add one."""
    try:
        from safo import exempt_touch, exemptions

        prompt = tool_input.get("prompt")
        today = ctx.now.astimezone(dt.UTC).date()
        model, kind = tool_input.get("model"), tool_input.get("subagent_type")
        until = touch_by if touch_by is not None else decide_by
        found: list[Any] = []

        def ask(payload: str, label: str, timeout: float) -> str | None:
            needed = dispatch_hooks.GUARD_TIMEOUT_SECONDS
            if _installed_timeout is not None and _installed_timeout < needed:  # never start a prompt that cannot end
                raise exemptions.TouchRefused(
                    f"the installed guard hook allows {_installed_timeout} s, not the {needed} s a key touch needs; "
                    f'set "timeout": {needed} on the guard hook and "env": {{"SAFO_GUARD_TIMEOUT": "{needed}"}} in '
                    "settings.json (safo hooks status shows it)"
                )
            return exempt_touch.sign(ctx, payload, label, timeout)

        if run is not None:  # the watchdog waits for the touch, but never past the point the decision is due
            run.wake_at = max(run.wake_at, min(until + EXEMPT_JOIN_GRACE_SECONDS + 0.25, decide_by - 0.25))

        def work() -> None:
            try:
                found.append(
                    exemptions.apply(
                        verdict,
                        prompt if isinstance(prompt, str) else "",
                        ctx.env,
                        today,
                        deadline=decide_by - 1.0,
                        model=model if isinstance(model, str) else "",
                        subagent_type=kind if isinstance(kind, str) else "",
                        now=ctx.now,
                        touch=ask,
                        touch_deadline=until,
                    )
                )
            except Exception:
                found.append(None)

        # The whole exemption path runs in a worker the guard waits for only until the touch deadline plus a short
        # grace: whatever blocks in it (a key scan, a signer, a lock), the guard still writes its denial in time.
        worker = threading.Thread(target=work, name="safo-exemptions", daemon=True)
        worker.start()
        worker.join(max(0.0, until - time.monotonic()) + EXEMPT_JOIN_GRACE_SECONDS)
        if worker.is_alive():
            if run is not None:
                run.overran = True  # emit the original decision and exit without persistence
            raise TimeoutError("the exemptions worker overran")
        if not found or found[0] is None:
            raise TimeoutError("the exemptions check did not finish")
        result = found[0]
        return result.verdict, result.exempted, list(result.notices)
    except Exception:
        return (
            verdict,
            (),
            [("SAFO exemptions: the exemptions check failed, so no exemption applies", "exemption-ignored")],
        )


_SHELL_PARAM_PLAIN = re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*")
_SHELL_QUOTES = str.maketrans("", "", "'\"\\+")
_SHELL_SPLIT_PUNCT = str.maketrans("", "", ", \t")
_BREAKER_RESET_CONTEXT = ("hooks", "safo", "python", "cli", "denialbreaker", "agy-hook", "agyhook")
_PTY_TOKENS = ("pty.", "import pty", "from pty", "openpty", "script -")


def _strip_brace_expansions(command: str) -> str:
    """Single-pass O(n) stripper for arbitrarily nested balanced `${...}` expansions.

    Tracks single quotes, double quotes, and backslash escapes inside `${...}` so quoted closing braces such as
    `${x+"}"}` or `${x+'}'}` do not terminate the expansion early. Unmatched `${` tokens keep their trailing text
    intact so an attacker cannot hide a reset command after an unclosed expansion.
    """
    out: list[str] = []
    # Stack frames: (is_param_expansion, start_idx_in_out, outer_in_sq, outer_in_dq)
    opens: list[tuple[bool, int, bool, bool]] = []
    in_sq = False
    in_dq = False
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if not opens:
            if ch == "$" and i + 1 < n and command[i + 1] == "{":
                opens.append((True, len(out), False, False))
                in_sq = False
                in_dq = False
                out.append("$")
                out.append("{")
                i += 2
                continue
            out.append(ch)
            i += 1
            continue
        if in_sq:
            out.append(ch)
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if in_dq:
            if ch == "\\" and i + 1 < n:
                out.append(ch)
                out.append(command[i + 1])
                i += 2
                continue
            if ch == '"':
                out.append(ch)
                in_dq = False
                i += 1
                continue
            if ch == "$" and i + 1 < n and command[i + 1] == "{":
                opens.append((True, len(out), in_sq, in_dq))
                in_sq = False
                in_dq = False
                out.append("$")
                out.append("{")
                i += 2
                continue
            out.append(ch)
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            out.append(ch)
            out.append(command[i + 1])
            i += 2
            continue
        if ch == "'":
            in_sq = True
            out.append(ch)
            i += 1
            continue
        if ch == '"':
            in_dq = True
            out.append(ch)
            i += 1
            continue
        if ch == "$" and i + 1 < n and command[i + 1] == "{":
            opens.append((True, len(out), in_sq, in_dq))
            in_sq = False
            in_dq = False
            out.append("$")
            out.append("{")
            i += 2
            continue
        if ch == "{":
            opens.append((False, len(out), in_sq, in_dq))
            in_sq = False
            in_dq = False
            out.append(ch)
            i += 1
            continue
        if ch == "}":
            is_param, pos, in_sq, in_dq = opens.pop()
            if is_param:
                del out[pos:]
            else:
                out.append(ch)
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _normalize_shell_for_breaker_reset(command: str) -> str:
    """Linear O(n) de-obfuscation removing quotes, backslashes, concatenation `+`, and nested parameter expansions."""
    text = _strip_brace_expansions(command)
    text = _SHELL_PARAM_PLAIN.sub("", text)
    return text.translate(_SHELL_QUOTES).lower()


_BREAKER_DENY_MSG = "rule denial-breaker: agents cannot reset the denial circuit breaker; wait for a human message"
_BREAKER_SAFE_READONLY = frozenset(
    {"rg", "grep", "egrep", "fgrep", "zgrep", "cat", "head", "tail", "wc", "diff", "ls", "stat"}
)
_BREAKER_SAFE_ENV_KEYS = frozenset({"LC_ALL", "LANG", "NO_COLOR", "TERM"})
_BREAKER_SAFE_ENV_VAL = re.compile(r"^[A-Za-z0-9_.+-]{0,32}$")
_BREAKER_SAFE_SORT_SHORT = frozenset("bdfghiMnrRsuVz")
_BREAKER_SAFE_SORT_LONG = frozenset(
    {
        "--ignore-leading-blanks",
        "--dictionary-order",
        "--ignore-case",
        "--general-numeric-sort",
        "--human-numeric-sort",
        "--month-sort",
        "--numeric-sort",
        "--reverse",
        "--stable",
        "--unique",
        "--version-sort",
        "--",
    }
)
_BREAKER_SAFE_PIPE_SINKS = frozenset(
    {"head", "tail", "wc", "sort", "uniq", "cut", "tr", "grep", "egrep", "fgrep", "rg", "cat", "nl"}
)
_BREAKER_SAFE_GIT_SUBS = frozenset(
    {"status", "diff", "log", "show", "grep", "blame", "branch", "rev-parse", "ls-files", "add", "commit", "reset"}
)
_BREAKER_SAFE_GH_SUBS = frozenset({"view", "list", "comment", "create", "edit", "diff", "checks", "status"})
_BREAKER_SAFE_PY_MODS = frozenset({"pytest", "unittest", "py_compile", "ruff", "mypy"})
_BREAKER_PY_CMD = re.compile(r"^python(?:\d+(?:\.\d+)*)?$")
_BREAKER_ENV_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def _breaker_text_hits(text: str) -> bool:
    """True when `text` matches any breaker-reset, legacy user-prompt, or PTY reset signature."""
    raw_lower = text.lower()
    norm = _normalize_shell_for_breaker_reset(text)
    compact = norm.translate(_SHELL_SPLIT_PUNCT)
    for view in (raw_lower, norm):
        has_context = any(tok in view for tok in _BREAKER_RESET_CONTEXT)
        if has_context and (
            "breaker-reset" in view
            or ("breaker" in view and "reset" in view)
            or "breaker-reset" in compact
            or "breakerreset" in compact
        ):
            return True
        if ("safo-agy-hook" in view or "agyhook" in view) and "user-prompt" in view:
            return True
        if any(tok in view for tok in _PTY_TOKENS) and (
            "breaker" in view or "denialbreaker" in view or ("safo" in view and "hooks" in view)
        ):
            return True
    return False


def _split_breaker_pipelines(command: str) -> list[list[str]] | None:
    """Single-pass O(n) shell splitter into lists of pipeline stages (`;`, `&&`, `||`, `&`, newline separate
    pipelines; `|` separates stages within a pipeline). Returns None (fail closed) on unbalanced quotes,
    trailing backslash, or active command/process substitution (`$(`, backtick, `<(`, `>(` outside single quotes)."""
    pipelines: list[list[str]] = []
    current_pipe: list[str] = []
    buf: list[str] = []
    in_sq = False
    in_dq = False
    i = 0
    n = len(command)

    def flush_stage() -> None:
        stage = "".join(buf).strip()
        buf.clear()
        if stage:
            current_pipe.append(stage)

    def flush_pipeline() -> None:
        flush_stage()
        if current_pipe:
            pipelines.append(list(current_pipe))
            current_pipe.clear()

    while i < n:
        ch = command[i]
        if in_sq:
            buf.append(ch)
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if in_dq:
            if ch == "\\" and i + 1 < n:
                buf.append(ch)
                buf.append(command[i + 1])
                i += 2
                continue
            if ch == "`" or (ch == "$" and i + 1 < n and command[i + 1] == "("):
                return None
            buf.append(ch)
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if ch == "\\":
            if i + 1 >= n:
                return None
            buf.append(ch)
            buf.append(command[i + 1])
            i += 2
            continue
        if ch == "'":
            in_sq = True
            buf.append(ch)
            i += 1
            continue
        if ch == '"':
            in_dq = True
            buf.append(ch)
            i += 1
            continue
        if ch == "`" or (ch in "$<>" and i + 1 < n and command[i + 1] == "("):
            return None
        if ch in ";\n":
            flush_pipeline()
            i += 1
            continue
        if ch == "&":
            if i + 1 < n and command[i + 1] == "&":
                flush_pipeline()
                i += 2
                continue
            # Keep `2>&1` / `>&` / `&>` redirections inside the stage; background `&` separates pipelines.
            prev_ch = command[i - 1] if i > 0 else ""
            next_ch = command[i + 1] if i + 1 < n else ""
            if prev_ch in "<>" or next_ch == ">":
                buf.append(ch)
                i += 1
                continue
            flush_pipeline()
            i += 1
            continue
        if ch == "|":
            if i + 1 < n and command[i + 1] == "|":
                flush_pipeline()
                i += 2
                continue
            if i + 1 < n and command[i + 1] == "&":
                flush_stage()
                i += 2
                continue
            flush_stage()
            i += 1
            continue
        buf.append(ch)
        i += 1
    if in_sq or in_dq:
        return None
    flush_pipeline()
    return pipelines


def _tokenize_breaker_stage(stage: str) -> tuple[list[tuple[str, bool]], bool] | None:
    """Linear O(n) tokenizer for one simple pipeline stage returning `([(word, was_quoted_or_escaped), ...],
    has_file_redir)`. Rejects unquoted parentheses, output file redirects (`>`/`>>` except `2>&1` or `/dev/null`),
    and unbalanced quotes."""
    tokens: list[tuple[str, bool]] = []
    has_file_redir = False
    i = 0
    n = len(stage)
    while i < n:
        while i < n and stage[i] in " \t":
            i += 1
        if i >= n:
            break
        if stage[i] in "()":
            return None
        if stage[i] in "<>":
            op_start = i
            while i < n and stage[i] in "<>&":
                i += 1
            op = stage[op_start:i]
            while i < n and stage[i] in " \t":
                i += 1
            tgt_start = i
            while i < n and stage[i] not in " \t<>()":
                i += 1
            tgt = stage[tgt_start:i]
            if ">" in op and not (op.endswith(">&") and tgt.isdigit()) and tgt != "/dev/null":
                has_file_redir = True
            continue
        # Handle fd-prefixed redirection like `2>&1` or `2>/dev/null`.
        if stage[i].isdigit() and i + 1 < n and stage[i + 1] in "<>":
            i += 1
            continue
        word: list[str] = []
        decorated = False
        while i < n and stage[i] not in " \t<>()":
            ch = stage[i]
            if ch == "'":
                decorated = True
                i += 1
                while i < n and stage[i] != "'":
                    word.append(stage[i])
                    i += 1
                if i >= n:
                    return None
                i += 1
            elif ch == '"':
                decorated = True
                i += 1
                while i < n and stage[i] != '"':
                    if stage[i] == "\\" and i + 1 < n:
                        word.append(stage[i + 1])
                        i += 2
                    else:
                        word.append(stage[i])
                        i += 1
                if i >= n:
                    return None
                i += 1
            elif ch == "\\":
                if i + 1 >= n:
                    return None
                decorated = True
                word.append(stage[i + 1])
                i += 2
            else:
                word.append(ch)
                i += 1
        tokens.append(("".join(word), decorated))
    return tokens, has_file_redir


def _breaker_stage_command(stage: str) -> tuple[str, list[tuple[str, bool]], bool] | None:
    """Return `(basename_cmd, rest_tokens, has_file_redir)` if the stage begins with a plain unquoted, un-expanded
    literal command name; None (fail closed) for dynamic, quoted, or unparseable commands."""
    parsed = _tokenize_breaker_stage(stage)
    if parsed is None:
        return None
    tokens, has_file_redir = parsed
    idx = 0
    while idx < len(tokens) and not tokens[idx][1] and _BREAKER_ENV_ASSIGN.match(tokens[idx][0]):
        key, _, val = tokens[idx][0].partition("=")
        if key not in _BREAKER_SAFE_ENV_KEYS or _BREAKER_SAFE_ENV_VAL.fullmatch(val) is None:
            return None
        idx += 1
    if idx >= len(tokens):
        return None
    cmd_word, decorated = tokens[idx]
    if decorated or any(ch in cmd_word for ch in "$`{}*?[]"):
        return None
    base = cmd_word.rsplit("/", 1)[-1]
    return base, tokens[idx + 1 :], has_file_redir


def _is_safe_breaker_stage(base: str, args: list[tuple[str, bool]], has_file_redir: bool) -> bool:
    """True only when a single command stage is a proven non-breaker-resetting dev/inspection command (#1339)."""
    if has_file_redir:
        return False
    if base in _BREAKER_SAFE_READONLY:
        return not (
            base == "rg"
            and any(
                w in ("--pre", "--hostname-bin") or w.startswith(("--pre=", "--hostname-bin=", "--pr=", "--hos="))
                for w, _ in args
            )
        )
    if base == "git":
        i = 0
        while i < len(args) and args[i][0].startswith("-"):
            opt = args[i][0]
            if opt == "-C":
                if i + 1 >= len(args) or any(ch in args[i + 1][0] for ch in "$`{}*?[]"):
                    return False
                i += 2
            elif opt in ("--no-pager", "-P"):
                i += 1
            else:
                return False
        if i >= len(args) or args[i][1]:
            return False
        sub = args[i][0]
        if sub not in _BREAKER_SAFE_GIT_SUBS:
            return False
        return not (
            sub == "grep"
            and any(w in ("-O", "--open-files-in-pager") or w.startswith(("-O", "--open")) for w, _ in args[i + 1 :])
        )
    if base == "gh":
        i = 0
        while i < len(args) and args[i][0] in ("-R", "--repo"):
            i += 2
        if i + 1 >= len(args) or args[i][1] or args[i + 1][1]:
            return False
        return args[i][0] in ("issue", "pr") and args[i + 1][0] in _BREAKER_SAFE_GH_SUBS
    if base in ("pytest", "ruff", "mypy"):
        return True
    if _BREAKER_PY_CMD.fullmatch(base):
        i = 0
        while i < len(args):
            opt, dec = args[i]
            if dec:
                return False
            if opt == "-m":
                if i + 1 >= len(args) or args[i + 1][1]:
                    return False
                return args[i + 1][0] in _BREAKER_SAFE_PY_MODS
            if opt == "-c" or (opt.startswith("-") and "c" in opt[1:]):
                return False
            if opt.startswith("-"):
                i += 1
                continue
            return False
    return False


def _is_safe_breaker_pipe_sink(base: str, args: list[tuple[str, bool]], has_file_redir: bool) -> bool:
    """True only when a downstream pipeline stage cannot write files or execute external commands (#1339)."""
    if has_file_redir or base not in _BREAKER_SAFE_PIPE_SINKS:
        return False
    if base in _BREAKER_SAFE_READONLY:
        return _is_safe_breaker_stage(base, args, has_file_redir)
    if base == "sort":
        for word, dec in args:
            if not word.startswith("-") or word == "-":
                continue
            if dec:
                return False
            if word.startswith("--"):
                if word not in _BREAKER_SAFE_SORT_LONG:
                    return False
            elif not all(ch in _BREAKER_SAFE_SORT_SHORT for ch in word[1:]):
                return False
        return True
    if base == "uniq":
        # `uniq INPUT OUTPUT` writes to a second positional file operand; allow flags-only in pipes.
        return all(word.startswith("-") and not dec for word, dec in args)
    return True


def refuse_breaker_reset(payload: Mapping[str, Any]) -> None:
    """Refuse agent Bash calls attempting to reset the denial circuit breaker (strictly O(n)).

    Trust boundary (docs/design/denial-circuit-breaker.md): denialbreaker is a same-user brake against confused or
    retry-looping agents, not an OS privilege boundary against a hostile same-user process; root-owned approvalbroker
    provides the OS privilege boundary. This check blocks direct, string-concatenated, PTY-wrapped, and legacy
    `safo-agy-hook --event user-prompt` reset attempts from agent Bash calls while allowing command-verified read-only
    searches, git/gh metadata commands, and pytest/py_compile invocations (#1339).
    """
    if payload.get("tool_name") != BASH_TOOL:
        return
    tool_input = payload.get("tool_input")
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not isinstance(command, str) or not command:
        return
    # Fast path: commands with zero breaker-reset / user-prompt / PTY markers pass in one linear pass.
    if not _breaker_text_hits(command):
        return
    pipelines = _split_breaker_pipelines(command)
    if pipelines is None:
        raise GeminiEventDeny(BREAKER_RESET_DENIAL, _BREAKER_DENY_MSG)
    for stages in pipelines:
        parsed_stages = [_breaker_stage_command(stage) for stage in stages]
        if any(item is None for item in parsed_stages):
            raise GeminiEventDeny(BREAKER_RESET_DENIAL, _BREAKER_DENY_MSG)
        # If a pipeline feeds into any command outside the safe display/filter sink set, inspect the whole pipeline.
        if len(stages) > 1:
            downstream_safe = all(
                item is not None and _is_safe_breaker_pipe_sink(item[0], item[1], item[2]) for item in parsed_stages[1:]
            )
            if not downstream_safe:
                if _breaker_text_hits(" | ".join(stages)):
                    raise GeminiEventDeny(BREAKER_RESET_DENIAL, _BREAKER_DENY_MSG)
                continue
        for stage, parsed in zip(stages, parsed_stages, strict=True):
            if parsed is None:
                raise GeminiEventDeny(BREAKER_RESET_DENIAL, _BREAKER_DENY_MSG)
            base, args, has_file_redir = parsed
            if not _breaker_text_hits(stage):
                continue
            if not _is_safe_breaker_stage(base, args, has_file_redir):
                raise GeminiEventDeny(BREAKER_RESET_DENIAL, _BREAKER_DENY_MSG)


def _emit_breaker_denial(ctx: LocalContext, run: Run, reason: str) -> bool:
    run.breaker_own = True
    run.deny = True
    verdict = Verdict((dispatch_hooks.DENIAL_BREAKER,), (reason,), "", False, False)
    when = ctx.now.strftime("%Y-%m-%dT%H:%M:%S")
    record = log_record(when, "deny", read_mode(ctx.env), verdict, False, "healthy", "denial-breaker")
    emit_then_persist(ctx, run, json.loads(guard_output("deny", verdict)), state_dir(ctx.env), record)
    return True


def _check_denial_breaker(ctx: LocalContext, run: Run, payload: Mapping[str, Any]) -> bool:
    """Evaluate the denial circuit breaker before running rules. Returns True when the call is refused.

    Report mode never refuses normal denial streaks (logs soak only); enforce mode fails closed on missing/invalid
    session_id, unavailable/uncreatable state, or tripped sessions; corrupt or symlinked state files always fail closed.
    """
    db_cfg = denialbreaker.parse_config(ctx.env)
    enforce = db_cfg.mode == "enforce"
    raw_sid = payload.get("session_id")
    db_folder = denialbreaker.state_folder(ctx.env)
    if not isinstance(raw_sid, str) or not raw_sid.strip():
        if enforce:
            return _emit_breaker_denial(
                ctx,
                run,
                "Denial circuit breaker: missing or invalid session_id in enforce mode; call refused.",
            )
        return False
    if db_folder is None:
        if enforce:
            return _emit_breaker_denial(
                ctx,
                run,
                "Denial circuit breaker: state folder unavailable in enforce mode; call refused.",
            )
        return False
    run.breaker_session = raw_sid
    now_ts = ctx.now.timestamp()

    def _check_state() -> denialbreaker.Verdict:
        if enforce:
            try:
                guardlog.ensure_dir(db_folder)
            except (OSError, PermissionError, ValueError):
                return denialbreaker.Verdict(False, False, diagnostic="state-unavailable")
            if not os.access(db_folder, os.W_OK | os.X_OK):
                return denialbreaker.Verdict(False, False, diagnostic="state-unavailable")
        return denialbreaker.check(db_folder, raw_sid, db_cfg, now_ts)

    done, checked = run_bounded(_check_state, io_budget(run), run)
    if not done or checked is None:
        if enforce:
            return _emit_breaker_denial(
                ctx,
                run,
                "Denial circuit breaker: state check timed out in enforce mode; call refused.",
            )
        return False
    if checked.refuse or checked.diagnostic == "state-corrupt":
        reason = checked.message or denialbreaker.TRIP_MESSAGE
        if checked.diagnostic == "state-corrupt":
            reason = f"{reason} (state-corrupt)"
        return _emit_breaker_denial(ctx, run, reason)
    if enforce and checked.diagnostic in ("session-invalid", "state-unavailable"):
        return _emit_breaker_denial(
            ctx,
            run,
            f"Denial circuit breaker: cannot verify state in enforce mode ({checked.diagnostic}); call refused.",
        )
    if checked.tripped:
        run.breaker_soak = True
        if denialbreaker.explicit_mode(ctx.env) == "report":
            run.breaker_note = "Denial circuit breaker (report mode): session would trip; no tool call refused."
    return False


def guard(ctx: LocalContext, args: argparse.Namespace, started: float | None = None, run: Run | None = None) -> None:
    # The hook's whole budget is GUARD_TIMEOUT_SECONDS from the start of the process; lookups get what is left of it
    # less a margin, so the decision is always written before the host gives up on the hook.
    begun = time.monotonic() if started is None else started
    deadline, decide_by, hard = budget_points(begun)
    # One clock for the whole hook: the re-probe, the lookup and the log wait all draw on it, and the log wait ends
    # before the host's own timeout, so a decision is written however slow the endpoint, the tracker or the lock is.
    run = run or Run()
    run.hard = hard
    run.decide_by = decide_by
    run.limit = limit_point(begun)

    def probe_timeout(wanted: float) -> float:
        """Per request: what is wanted, or less when two requests and the lookup would not fit in what is left."""
        return min(wanted, (deadline - time.monotonic() - LOOKUP_RESERVE_SECONDS) / 2)

    source = EventStream(ctx)
    raw = b""
    try:
        raw, oversize = read_event(source, deadline, run)
        if oversize:
            raise OversizeEvent(raw[:4096])
        payload = loads(raw)
        if not isinstance(payload, dict):
            raise ValueError("invalid event")
    except EventTimeout as err:
        if not err.partial:
            raise  # nothing arrived at all: the degraded allow, as before
        found = scan_event(None, err.partial)
        raise GeminiEventDeny("timeout", _UNREADABLE if found == "marker" else _UNVERIFIABLE) from None
    except (ValueError, UnicodeError):
        # Never decided from a prefix: an oversized event is read to the end (up to the hard limit) and checked whole.
        found = scan_event(source if len(raw) > MAX_BYTES else None, raw)
        if found == "marker":
            raise GeminiEventDeny("input-parse", _UNREADABLE) from None
        if found == "limit":
            raise GeminiEventDeny("input-oversize", _TOO_LARGE) from None
        if found == "slow":
            raise GeminiEventDeny("input-oversize", _UNVERIFIABLE) from None
        refuse_oversized_exemption_write(ctx, raw)
        raise
    if not isinstance(payload.get("tool_name"), str):
        raise ValueError("missing tool name")
    tool = payload["tool_name"]
    run.parsed_non_agent = bool(tool) and tool not in AGENT_TOOLS and tool != "SwarmModel"
    raw_sid = payload.get("session_id")
    if isinstance(raw_sid, str) and raw_sid.strip():
        run.breaker_session = raw_sid
    refuse_exemption_write(ctx, payload)
    refuse_breaker_reset(payload)
    if tool in (BASH_TOOL, *AGENT_TOOLS, "SwarmModel") and _check_denial_breaker(ctx, run, payload):
        return
    if payload.get("tool_name") == BASH_TOOL:
        tool_input = payload.get("tool_input")
        command = tool_input.get("command") if isinstance(tool_input, dict) else None
        if isinstance(command, str):
            run.capture_text = command
            run.capture_tool = BASH_TOOL
        try:
            shell_vendor_check(payload, deadline)
        except GeminiEventDeny as err:
            run.capture_verdict = "deny"
            run.capture_rule = err.code
            raise
        lead_wait(ctx, args, payload, deadline, run)
        if not run.attempted:
            if run.breaker_session and not run.breaker_own and not run.overran:
                db_cfg = denialbreaker.parse_config(ctx.env)
                recorded = _record_denial_breaker_bounded(ctx, run, "allow", before_emit=True)
                if db_cfg.mode == "enforce" and not recorded:
                    _emit_breaker_denial(
                        ctx,
                        run,
                        "Denial circuit breaker: failed to persist allow state in enforce mode; call refused.",
                    )
                    return
                with contextlib.suppress(Exception):
                    db_folder = denialbreaker.state_folder(ctx.env)
                    if db_folder is not None and run.breaker_soak:
                        denialbreaker.log_soak(
                            db_folder, run.breaker_session, "would-trip", db_cfg, ctx.now.timestamp()
                        )
            run.outage_note = quiet_outage_reminder(ctx, args, payload, deadline, run)
            if run.outage_note or run.breaker_note:
                emit(ctx, run, {"hookSpecificOutput": {"hookEventName": "PreToolUse"}})
        return
    client = payload_client(payload, getattr(args, "host_client", None))
    if client == dispatch_hooks.ANTIGRAVITY_CLIENT and payload["tool_name"] == "SwarmModel":
        tool_input = payload.get("tool_input")
        if payload.get("hook_event_name") != "PreToolUse" or not isinstance(tool_input, dict):
            raise ApprovalUnavailable
        try:
            switch_doc = load_config(ctx, args, deadline, run)
            denial = dispatch_hooks.antigravity_model_denial(
                switch_doc, [tool_input.get("model")], dispatch_hooks.approval_policy()
            )
        except Exception:
            raise ApprovalUnavailable from None
        if denial is not None:
            if not run.overran:
                _record_denial_breaker_bounded(ctx, run, "deny", before_emit=True)
            emit(ctx, run, json.loads(guard_output("deny", denial)))
        elif not run.overran:
            recorded = _record_denial_breaker_bounded(ctx, run, "allow", before_emit=True)
            if run.breaker_session and denialbreaker.parse_config(ctx.env).mode == "enforce" and not recorded:
                _emit_breaker_denial(
                    ctx,
                    run,
                    "Denial circuit breaker: failed to persist allow state in enforce mode; call refused.",
                )
        return
    if payload.get("tool_name") not in AGENT_TOOLS:
        return
    if payload.get("hook_event_name") != "PreToolUse" or not isinstance(payload.get("tool_input"), dict):
        raise ValueError("invalid dispatch")
    try:
        session = session_id(payload)
    except ValueError:
        if client == dispatch_hooks.ANTIGRAVITY_CLIENT and "extra_models" in payload["tool_input"]:
            raise ApprovalUnavailable from None
        raise
    mode, mode_state = read_mode_bounded(ctx, run)
    when = ctx.now.strftime("%Y-%m-%dT%H:%M:%S")
    folder = state_dir(ctx.env)
    doc = load_or_degrade(
        ctx, args, deadline, run, payload["tool_input"], client
    )  # None after the visible degraded allow
    if doc is None:
        return
    # A load that finished but used the budget leaves no time for the optional lookups: they are skipped (the re-probe
    # and the issue lookup both refuse to start with no time left) and the notice says so; the decision still follows
    # the usual rules for a brief that could not be verified.
    over_budget = time.monotonic() > deadline
    path = state_path(folder, session, doc) if folder else None
    binding_path = session_repo_path(folder, session) if folder else None
    now = ctx.now.timestamp()

    # The verdict never depends on state writes: probe state, the re-probe's lock and .attempt marker, the save of the
    # state, and the bound-repository read (with its utime) only decide HEALTH and the repository binding. They run
    # under a bound; if one does not finish, health is unknown, the binding is "not bound" (the existing fallback: no
    # exemption), no more state work is done in this dispatch, and the verdict is computed from the config alone.
    def read_phase() -> tuple[dict[str, Any] | None, bool, str | None]:
        attempted_before = path is not None and os.path.lexists(attempt_path(path))
        return read_state(path), attempted_before, read_bound_repo(binding_path, refresh=False)  # a pure read

    done, got = run_bounded(read_phase, io_budget(run), run)
    slow = not done or got is None
    state, attempted, bound = got if got is not None else (None, True, None)
    health = "unknown" if slow else state_health(state, doc.hooks.max_state_age_seconds, now)
    first_probe = False  # no state for this configuration, so the first dispatch under it probed at once
    probe_code = "probe"  # what the visible notice says; the log keeps its fixed enum
    needs_probe = not slow and path is not None and (health == "stale" or state is None)
    if needs_probe and probe_timeout(REPROBE_TIMEOUT_SECONDS) < MIN_REPROBE_TIMEOUT_SECONDS:
        # Too little of the hook's budget is left to ask an endpoint: skip the re-probe (nothing is claimed, so the
        # next dispatch may still try) and say so in the notice rather than risk the host killing the hook.
        probe_code = "reprobe-skipped"
    elif needs_probe and path is not None and health == "stale":
        # The configured age ran out mid-session: ask again, bounded and at most once a minute, and keep the answer.
        fresh, slow = bounded_reprobe(doc, path, now, probe_timeout(REPROBE_TIMEOUT_SECONDS), deadline, run)
        if fresh is not None:
            state, health = fresh, "healthy"
    elif needs_probe and path is not None:
        # Editing agents.yaml changes the state key and orphans the saved state. With no attempt recorded for the new
        # key, the claim succeeds at once (the one-a-minute limit has nothing to count from) and the probe gets longer;
        # a key that already has an attempt, however it got there, is retried only at the usual rate.
        first_probe = not attempted
        wanted = CONFIG_REPROBE_TIMEOUT_SECONDS if first_probe else REPROBE_TIMEOUT_SECONDS
        fresh, slow = bounded_reprobe(doc, path, now, probe_timeout(wanted), deadline, run)
        if fresh is not None and not (first_probe and not fresh["reachable"]):
            state, health = fresh, "healthy"
        elif first_probe:
            # The re-probe found nothing: a real outage or a miss, never reported as the edit it followed.
            probe_code = "reprobe-timeout"
            first_probe = False
    if slow:
        state, health, first_probe = None, "unknown", False
    # Unknown health stands down the local-step rule; model checks remain active.
    reachable = health == "healthy" and state is not None and state["reachable"] is True

    def remaining() -> float:
        return deadline - time.monotonic()

    cache_writes: list[tuple[tracking.Ref, float]] = []
    resolve = ctx.issue_lookup or tracking.gh_resolver(
        ctx.run,
        ctx.which,
        ctx.env,
        remaining,
        None if slow else folder,
        bounded=lambda work: run_bounded(work, io_budget(run), run),
        deferred=cache_writes,
    )
    # `bound` was read above (bound at SessionStart; never read from the working tree here)

    def repo() -> str | None:
        return bound

    try:

        def check() -> Verdict:
            return check_dispatch(
                doc,
                payload["tool_input"],
                reachable,
                resolve,
                repo,
                approval_check=approval_checker(ctx),
                terms=dispatch_private_terms_provider,
                deadline=min(decide_by - 1.5, begun + 0.6 * budget_total()),
                confirmed_outage=health == "healthy" and state is not None and state["reachable"] is False,
                client=client,
            )

        if approval_may_be_required(payload["tool_input"], doc, client):
            done, result = run_bounded(
                check,
                max(0.0, min(decide_by - 1.5, begun + 0.6 * budget_total()) - time.monotonic()),
                run,
            )
            if not done or result is None:
                raise ApprovalUnavailable
            verdict = result
        else:
            verdict = check()
    except Exception:
        if approval_may_be_required(payload["tool_input"], doc, client):
            raise ApprovalUnavailable from None
        # Another rule failed (tracking, the lookup, anything). The Gemini rules get their own fresh, short check, so a
        # failure elsewhere can never cancel a denial: a violation is denied, a clean brief is the degraded allow.
        reasons = gemini_reasons(ctx, payload["tool_input"], time.monotonic() + ISOLATED_CHECK_SECONDS)
        if reasons:
            raise GeminiEventDeny("unexpected", reasons) from None
        raise
    exempt_notices: list[tuple[str, str]] = []
    exempted: tuple[str, ...] = ()
    if verdict.rules:  # nothing is read, imported or verified for a clean brief
        verdict, exempted, exempt_notices = apply_exemptions(
            ctx, payload["tool_input"], verdict, decide_by, touch_point(begun), run
        )
    decision = decide(verdict, mode)
    if decision == "allow":
        run.outage_note = outage_reminder(state, doc.hooks.max_state_age_seconds, now)
    run.deny = decision == "deny"  # known from here on: an unexpected failure before the emit must still block
    # One visible notice per session for a probe that cannot be trusted; every dispatch is still logged with its health.
    # No state I/O at all after a slow state folder.
    seen = (
        Seen()
        if slow or run.overran
        else read_notices(
            folder, path, health != "healthy", run, Path(ctx.env["HOME"]) if ctx.env.get("HOME") else None
        )
    )
    marker = seen.marker
    # Every applicable notice goes in the line, highest priority first; the marker is cleared only once its notice is
    # in a delivered line, so a higher-priority notice never consumes it.
    notices: list[tuple[str, str]] = []
    if mode_state == "slow":
        notices.append((MODE_SLOW_NOTICE, "timeout"))
    elif mode_state != "healthy":
        notices.append(("mode", "mode"))
    if slow:
        notices.append((STATE_SLOW_NOTICE, "timeout"))
    if seen.skipped:
        notices.append((NOTICES_SKIPPED, "timeout"))
    if marker:
        notices.append((marker[0], "log-write"))
    if over_budget:
        notices.append((BUDGET_NOTICE, "timeout"))
    if health != "healthy" and seen.first:  # the probe notice is once per session: only while it is unclaimed
        notices.append((probe_code, "probe"))  # the log's enum has one probe code; the notice is specific
    output = guard_output(decision, verdict)
    note = ""
    # An exemption that applied is information, not a fault: it goes in the context line; a file or entry that was
    # ignored is a fault of the owner's file and is shown as a notice (lowest priority).
    notices.extend(item for item in exempt_notices if item[1] != "exempted")
    exempt_note = "; ".join(text for text, code in exempt_notices if code == "exempted")
    if first_probe and not notices:
        note = (
            "SAFO: no saved probe for this configuration (agents.yaml was edited mid-session, or this session has no "
            "probe yet), so the local LLM was probed now. A tracking_exempt_repos binding does not carry over to a new "
            "configuration: until the next session start no repository is exempt, and a brief without an open issue "
            "line is flagged."
        )
    if exempt_note:
        note = f"{note} {exempt_note}".strip()
    code = notices[0][1] if notices else ""
    record = log_record(
        when, decision, mode, verdict, reachable, "degraded" if mode_state != "healthy" else health, code
    )
    if exempted:  # the row names the rules that were exempted too, so the owner can see each one fire
        record["rules"] = [*record["rules"], *exempted]
        if code:
            record["notice_diagnostic"] = code
        record["diagnostic"] = "exempted"
    finish(
        ctx,
        run,
        folder,
        output,
        notices,
        record,
        note,
        marker[1] if marker else None,
        path if seen.first else None,
        binding_path if bound else None,
        after_emit=(lambda: store_cache(folder, cache_writes)) if folder is not None and cache_writes else None,
    )


def store_cache(folder: Path, writes: list[tuple[tracking.Ref, float]]) -> None:
    """The issue cache's writes, run only after the verdict is out, inside the post-delivery worker (bounded there)."""
    for ref, stamp in writes:
        tracking.cache_store(folder, ref, stamp)


def lead_wait(
    ctx: LocalContext,
    args: argparse.Namespace,
    payload: dict[str, Any],
    deadline: float,
    run: Run,
) -> None:
    """The lead-never-waits rule for one Bash call. Quiet and cheap for the usual call: nothing is read, logged or
    printed unless the command could wait, it is not run in the background and the session is the lead's."""
    if payload.get("agent_id") is not None:
        return  # the host adds agent_id to events raised inside a sub-agent; a monitor agent is allowed to watch
    tool_input = payload.get("tool_input")
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not isinstance(tool_input, dict) or not isinstance(command, str):
        raise ValueError("invalid command")
    if tool_input.get("run_in_background") is True or not leadwait.may_wait(command, deadline):
        return
    if payload.get("hook_event_name") != "PreToolUse":
        raise ValueError("invalid command event")
    doc = load_or_degrade(ctx, args, deadline, run)
    if doc is None:
        return
    setting = doc.hooks.lead_wait
    if setting.mode == "off":
        return
    kinds = leadwait.find_waits(command, setting.sleep_threshold_seconds, deadline)
    if not kinds:
        return
    session = session_id(payload)
    mode, mode_state = read_mode_bounded(ctx, run)
    effective = mode if setting.mode == "follow" else setting.mode
    folder = state_dir(ctx.env)
    path = state_path(folder, session, doc) if folder else None
    binding_path = session_repo_path(folder, session) if folder else None
    # Two exemptions, both with a stated reason: a comment on the call itself, or a repository listed with its reason in
    # agents.yaml (matched against the repository bound at SessionStart, never the working tree).
    # The bound-repository read (it also touches the file) runs under a bound. If it does not finish the repository
    # counts as not bound, the existing fallback: no exemption, so the wait is judged by the rule.
    done, bound_repo = run_bounded(lambda: read_bound_repo(binding_path, refresh=False), io_budget(run), run)
    slow = not done
    exempt = bool(leadwait.marker_reason(command, deadline)) or tracking.exempt(
        bound_repo if done else None, tuple(e.repo for e in setting.exempt_repos)
    )
    verdict = Verdict((LEAD_WAITS,), (leadwait.message(kinds),), "", False, False)
    decision = "allow" if exempt else decide(verdict, effective)
    run.capture_verdict = decision
    run.capture_rule = LEAD_WAITS
    run.deny = decision == "deny"
    seen = (
        Seen()
        if slow
        else read_notices(folder, path, False, run, Path(ctx.env["HOME"]) if ctx.env.get("HOME") else None)
    )  # bounded; none after a slow state folder
    marker = seen.marker
    notices: list[tuple[str, str]] = []
    if mode_state == "slow":
        notices.append((MODE_SLOW_NOTICE, "timeout"))
    elif mode_state != "healthy":
        notices.append(("mode", "mode"))
    if slow:
        notices.append((STATE_SLOW_NOTICE, "timeout"))
    if seen.skipped:
        notices.append((NOTICES_SKIPPED, "timeout"))
    if marker:
        notices.append((marker[0], "log-write"))
    output = guard_output(decision, verdict, "Delegate the wait; do not hold the lead's thread.")
    when = ctx.now.strftime("%Y-%m-%dT%H:%M:%S")
    health = "degraded" if mode_state != "healthy" else "healthy"
    record = log_record(when, decision, effective, verdict, False, health, notices[0][1] if notices else "")
    finish(
        ctx,
        run,
        folder,
        output,
        notices,
        record,
        "",
        marker[1] if marker else None,
        None,
        binding_path if bound_repo else None,
    )


CAPTURE_TIMEOUT_SECONDS = 0.5


def capture_after_verdict(ctx: LocalContext, args: argparse.Namespace, run: Run) -> None:
    """Best-effort capture after the host answer is fixed. Failure and timeout can never alter that answer."""
    if not run.capture_tool:
        return

    def work() -> None:
        try:
            config = load_agents_for(ctx, args).guard_capture
            # The configured deny list, read the same way the brief scan reads it. A config error raises here, and
            # the record is then not written at all: fail closed.
            deny = localdraft.load_deny(ctx.env, io.StringIO())
            guardcapture.record(
                config,
                run.capture_text,
                run.capture_tool,
                run.capture_verdict,
                run.capture_rule,
                ctx.now,
                deny,
            )
        except Exception:
            guardcapture.FAILURES.add()

    worker = threading.Thread(target=work, daemon=True, name="safo-guard-capture")
    worker.start()
    remaining = CAPTURE_TIMEOUT_SECONDS
    if run.hard is not None:
        remaining = min(remaining, max(0.0, run.hard - time.monotonic()))
    worker.join(remaining)
    if worker.is_alive():
        guardcapture.FAILURES.add()


def watchdog_potential(run: Run) -> bool:
    """Only a complete, parsed non-Agent event can exempt a run from the watchdog."""
    return not run.parsed_non_agent


WATCHDOG_ENABLED = True


def watchdog_denial() -> dict[str, Any]:
    verdict = Verdict(("approval-unavailable",), ("the approval check is unavailable",), "", False, False)
    return cast("dict[str, Any]", json.loads(guard_output("deny", verdict)))


def start_watchdog(ctx: LocalContext, run: Run, begun: float) -> None:
    """Enforce the whole-run deadline without consulting policy or storage."""
    if not WATCHDOG_ENABLED:
        return
    decide_by = run.decide_by if run.decide_by is not None else begun
    wake = min(decide_by - 1.0, begun + 0.7 * budget_total())

    def watch() -> None:
        while True:
            target = max(wake, run.wake_at)  # an exemption's key touch may move it later, never past decide_by
            if run.decided.wait(max(0.0, target - time.monotonic())):
                return
            if time.monotonic() >= max(wake, run.wake_at):
                break
        if not watchdog_potential(run):
            return
        done = threading.Event()
        result = emit(ctx, run, watchdog_denial(), watchdog_done=done)
        if result is EmitResult.LOST_RACE:
            return
        run.watchdog_code = 0 if result is EmitResult.DELIVERED else EXIT_BLOCK
        done.set()
        if result is EmitResult.FAILED:
            delivery_warning(ctx)
        hard_exit(run.watchdog_code)

    threading.Thread(target=watch, daemon=True, name="safo-guard-watchdog").start()


def delivery_warning(ctx: LocalContext) -> None:
    """Best-effort fixed message; a broken error stream cannot prevent blocking."""
    with contextlib.suppress(Exception):
        if ctx.err is not None:
            ctx.err.write("safo guard: decision could not be written, blocked\n")
            ctx.err.flush()


def run_guard(ctx: LocalContext, args: argparse.Namespace, begun: float | None = None, run: Run | None = None) -> int:
    global _installed_timeout
    _installed_timeout = installed_guard_timeout(ctx.env)
    try:
        return _run_guard(ctx, args, begun, run)
    finally:
        _installed_timeout = None


def _run_guard(ctx: LocalContext, args: argparse.Namespace, begun: float | None = None, run: Run | None = None) -> int:
    begun = time.monotonic() if begun is None else begun
    run = run or Run()
    _, run.decide_by, run.hard = budget_points(begun)
    run.limit = limit_point(begun)
    code = ""
    deny = ""
    check_ms: int | None = None
    start_watchdog(ctx, run, begun)
    try:
        guard(ctx, args, begun, run)
    except ApprovalUnavailable:
        if not run.attempted:
            run.deny = True
            try:
                when = ctx.now.strftime("%Y-%m-%dT%H:%M:%S")
                verdict = Verdict(("approval-unavailable",), ("the approval check is unavailable",), "", False, False)
                record = log_record(when, "deny", read_mode(ctx.env), verdict, False, "degraded")
                emit_then_persist(ctx, run, json.loads(guard_output("deny", verdict)), state_dir(ctx.env), record)
            except Exception:
                run.failed = True
    except GeminiEventDeny as err:
        code, deny, check_ms = err.code, err.reason, err.check_ms
    except TimeoutError:
        code = "timeout"
    except OversizeEvent:
        code = "input-oversize"
    except (ValueError, UnicodeError):
        code = "input-parse"
    except (Exception, KeyboardInterrupt, SystemExit):
        code = "unexpected"
    if code and not deny and not run.attempted and not (run.parsed_non_agent and code in ("timeout", "unexpected")):
        env = dict(ctx.env)
        if getattr(args, "agents", ""):
            env["SAFO_AGENTS"] = args.agents
        if getattr(args, "agents_local", ""):
            env["SAFO_AGENTS_LOCAL"] = args.agents_local
        reason = failsafe_deny(
            run.raw_prefix, env, parse_failure=code == "input-parse", oversized=code == "input-oversize"
        )
        if reason:
            run.deny = True
            try:
                verdict = Verdict(("approval-unavailable",), (reason,), "", False, False)
                record = log_record(
                    ctx.now.strftime("%Y-%m-%dT%H:%M:%S"),
                    "deny",
                    read_mode(ctx.env),
                    verdict,
                    False,
                    "degraded",
                    code if code in ("input-oversize", "input-parse") else "",
                )
                emit_then_persist(ctx, run, json.loads(guard_output("deny", verdict)), state_dir(ctx.env), record)
            except Exception:
                run.failed = True
    if code and not run.attempted:  # once any byte of a decision was attempted, nothing else is ever written
        if run.deny:
            run.failed = True  # a denial was computed but cannot be delivered: block on the exit code, say nothing else
        else:
            try:
                diagnostic(ctx, code, run=run, deny=deny, check_ms=check_ms)
            except Exception:
                run.failed = True
    capture_after_verdict(ctx, args, run)
    # Close the race with a watchdog still classifying the event. If it claimed the
    # line, guard_process must not terminate its writer before the flush completes.
    with run.decision_lock:
        run.decided.set()
        done = run.watchdog_done
    if done is not None:
        if not done.wait(max(0.0, min(run.decide_by, run.limit) - time.monotonic())):
            return EXIT_BLOCK
        return run.watchdog_code
    result = exit_code(run)
    if result == EXIT_BLOCK and (run.failed or run.expired):
        delivery_warning(ctx)
    return result


process_started: float | None = None
"""The start of this process on the monotonic clock, set only by arm_process_clock(): a test process that calls the
guard in-process must not count the time since pytest started."""


def arm_process_clock() -> None:
    """Called by the real entry (`safo.cli.run`: `python -m safo` and the console script) before anything else runs."""
    global process_started
    process_started = safo.PROCESS_STARTED


def process_begun(now: float) -> float:
    """Where the guard's budget starts: the process start when the real entry armed the clock and that start is recent
    (under one whole budget old), otherwise now (a test calling main() in a long-lived process)."""
    started = process_started
    if started is not None and 0.0 <= now - started <= budget_total():
        return started
    return now


def guard_process(ctx: LocalContext, args: argparse.Namespace) -> int:
    """`safo hooks guard` as a process: run the guard, then END the process through hard_exit with its exit code, on
    EVERY route: a normal return, a crash in the guard, KeyboardInterrupt, SystemExit (an exception that gets out is
    given the code of an undelivered decision, 2 if a denial had been computed and 1 if not, and then propagates where
    hard_exit returns, i.e. in tests). Interpreter shutdown would otherwise wait for any non-daemon thread and could
    let a left-behind worker run on; os._exit cannot. Nothing here touches standard output on the main thread (the
    decision was written and flushed by a thread with a deadline).

    The budget starts at the start of the PROCESS when the real entry has armed the clock (arm_process_clock), so
    interpreter start-up and package imports are inside it; otherwise (a test calling main() in a long-lived process)
    it starts now. An armed start that is not recent (older than the whole budget) is ignored too. A process that
    reaches this point after decide_by gets no time to write: a denial is an exit 2 with nothing written, anything else
    a silent exit 0. A process whose start-up alone reaches the host's timeout cannot be made safe from inside Python:
    that boundary is the host (`onFailure: block`, SAFO #130) or an external launcher."""
    begun = process_begun(time.monotonic())
    run = Run()
    code = EXIT_NOT_DELIVERED
    try:
        code = run_guard(ctx, args, begun, run)
    except BaseException:
        code = EXIT_BLOCK if run.deny else EXIT_NOT_DELIVERED
        raise
    finally:
        hard_exit(code)
    return code


def guard_argv(words: Sequence[str]) -> argparse.Namespace | None:
    """The arguments of `hooks guard`, parsed BY HAND and without argparse, whose error and help paths write to standard
    error synchronously. Exactly what the installer writes is accepted: `--agents PATH` and `--agents-local PATH`, each
    at most once, in either order, with a value. Anything else is None."""
    values = {"--agents": "", "--agents-local": ""}
    seen: set[str] = set()
    index = 0
    while index < len(words):
        flag = words[index]
        if flag not in values or flag in seen or index + 1 >= len(words):
            return None
        seen.add(flag)
        values[flag] = words[index + 1]
        index += 2
    return cast("argparse.Namespace", SimpleNamespace(agents=values["--agents"], agents_local=values["--agents-local"]))


def salvage_argv(words: Sequence[str]) -> argparse.Namespace:
    """What can still be read from a line guard_argv refused: `--agents` and `--agents-local`, as `--opt V` or `--opt=V`
    (exact spellings, last one wins as argparse would), found by a lenient scan that ignores every other word.
    Value rule: `--opt=V` keeps ANY non-empty V, a leading dash included (`--agents=-strict.yaml` is a path). For
    `--opt V` the next word is the value unless it is empty or is itself an option of the guard grammar (exactly
    `--agents`, `--agents-local`, either with `=...`, `-h`, `--help`, `--`, or any other word shaped like a long option,
    `--...`); then the option is value-less (absent) and that word stays unread, so it is still seen as a flag. A
    single-dash word (`-strict.yaml`) is a path and is kept. The strict file the installer wrote must not be lost to a
    stray word."""
    values = {"--agents": "", "--agents-local": ""}
    index = 0
    while index < len(words):
        word = words[index]
        index += 1
        name, equals, value = word.partition("=")
        if name not in values:
            continue
        if not equals:
            if index >= len(words):
                break
            value = words[index]
            if value.startswith("--") or value == "-h":
                continue
            index += 1
        if value:
            values[name] = value
    return cast("argparse.Namespace", SimpleNamespace(agents=values["--agents"], agents_local=values["--agents-local"]))


def guard_command(words: Sequence[str]) -> int:
    """The real entry for `safo hooks guard WORDS` (called by `safo.cli.run` before argparse is even built). A command
    line the installer could have written goes straight into guard_process. Any other guard-shaped line (a stale or
    edited install, an unknown flag, --help, a near-miss spelling) is a configuration error, not a policy decision, and
    it must not print to standard error or end in argparse's exit 2. But it is also NOT a reason to skip the rules:
    the guard still reads the event on standard input and computes its verdict with the safest defaults it has (default
    configuration discovery, the mode the installed guard reads, and any explicit --agents / --agents-local path
    salvaged from the bad words), so a denyable event is denied (exit 2) and an allowable one allowed,
    through guard_process: one hard exit, inside the deadline.

    Only when no verdict can be computed at all (standard input holds no readable event: empty, closed, unparseable)
    does the guard's own cannot-tell path apply, the visible degraded allow (exit 0 if the line was delivered, 1 if
    not), as for every other guard failure."""
    ctx = LocalContext(sys.stdout, os.environ, dt.datetime.now(dt.UTC))
    args = guard_argv(words)
    if args is None:
        args = salvage_argv(words)
    return guard_process(ctx, args)


def settings_bytes(path: Path) -> bytes | None:
    try:
        return bounded_read(path)
    except FileNotFoundError:
        return None


def identity(path: Path) -> tuple[int, int, int, int] | None:
    """Which file this is, not only what it says: device, inode, size and modification time. None when absent."""
    try:
        info = os.stat(path)
    except FileNotFoundError:
        return None
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)


def read_settings(path: Path) -> Any:
    try:
        raw = settings_bytes(path)
        return loads(raw) if raw is not None else {}
    except (OSError, ValueError, UnicodeError):
        raise ConfigError("settings: invalid JSON, nonregular or oversized file; fix it by hand first") from None


def install_settings(target: Path, probe_command: str, guard_command: str, dry_run: bool = False) -> bool:
    try:
        return _install_locked(target, probe_command, guard_command, dry_run)
    except TimeoutError:
        raise ConfigError("settings: another installer holds the lock; nothing changed, try again") from None


def _install_locked(target: Path, probe_command: str, guard_command: str, dry_run: bool) -> bool:
    with (
        contextlib.nullcontext()
        if dry_run
        else file_lock(target.with_name(target.name + ".safo.lock"), check_dir=False)
    ):
        try:
            seen = identity(target)
            original = settings_bytes(target)
            if identity(target) != seen:
                raise ConfigError("settings changed while installing; nothing replaced")
            settings = loads(original) if original is not None else {}
            settings, changed = merge_settings(settings, probe_command, guard_command)
            if not changed or dry_run:
                return changed
            mode = target.stat().st_mode & 0o777 if original is not None else 0o600
            backup: Path | None = None
            if original is not None:
                # A retained private random backup precedes replacement; never truncate a pre-existing name.
                fd, name = tempfile.mkstemp(prefix=f".{target.name}.backup-", dir=target.parent)
                backup = Path(name)
                with os.fdopen(fd, "wb") as handle:
                    handle.write(original)
                    handle.flush()
                    os.fsync(handle.fileno())

            # Cooperating installers share the lock. External writers must not change the originally read bytes.
            # A conflict replaces nothing, so the backup it would have protected is removed; a failed write keeps it.
            # The identity is checked as well as the bytes: a writer that swaps in a new file with the same bytes
            # (an editor's rename, a dotfiles sync) passes a bytes-only check and would then be overwritten.
            def unchanged() -> None:
                if settings_bytes(target) != original:
                    if backup is not None:
                        backup.unlink(missing_ok=True)
                    raise ConfigError("settings: concurrent edit detected; nothing replaced")
                if identity(target) != seen:
                    if backup is not None:
                        backup.unlink(missing_ok=True)
                    raise ConfigError("settings changed while installing; nothing replaced")

            unchanged()
            write_text(target, json.dumps(settings, indent=2) + "\n", mode, before_replace=unchanged, check_dir=False)
            return True
        except (OSError, ValueError, UnicodeError):
            raise ConfigError("settings: invalid JSON, nonregular file or write failure; nothing replaced") from None


def hook_command(args: argparse.Namespace, subcommand: str) -> str:
    if not COMMAND.fullmatch(args.command):
        raise ConfigError("--command: expected a program and arguments of letters, digits and . _ / - only")
    launcher = tuple(shlex.split(args.command))
    if launcher not in (("safo",), ("python3", "-m", "safo")):
        if len(launcher) != 1 or not is_safo_path(launcher[0]):
            raise ConfigError(
                "--command: supported launchers are safo, python3 -m safo, or the absolute path of a safo executable"
            )
        try:
            regular = stat.S_ISREG(os.stat(launcher[0]).st_mode)  # follows a pipx symlink to the real script
        except OSError:
            regular = False
        if not regular or not os.access(launcher[0], os.X_OK):
            raise ConfigError("--command: the safo path is not an existing regular executable file")
    if subcommand == "guard":  # the guard has its own entry point; the same launcher, resolved the same way
        if launcher == ("safo",):
            command = "safo-guard"
        elif launcher == ("python3", "-m", "safo"):
            command = "python3 -m safo.guard"
        else:
            command = str(Path(launcher[0]).with_name("safo-guard"))
            for sibling in (command, str(Path(launcher[0]).with_name("safo-merge-hint"))):
                try:
                    regular = stat.S_ISREG(os.stat(sibling).st_mode)
                except OSError:
                    regular = False
                if not regular or not os.access(sibling, os.X_OK):
                    name = Path(sibling).name
                    raise ConfigError(
                        f"--command: no {name} executable beside that safo; reinstall safo so the console script exists"
                    )
    else:
        command = f"{args.command} hooks {subcommand}"
    for flag, value in (("--agents", args.agents), ("--agents-local", args.agents_local)):
        if value:
            command += f" {flag} {shlex.quote(str(Path(value).resolve()))}"
    return command


def write_mode(ctx: LocalContext, value: str) -> None:
    folder = config_dir(ctx.env)
    if folder is None:
        raise ConfigError("HOME is not set, so there is nowhere to keep the guard mode")
    try:
        write_text(folder / guardlog.MODE_NAME, value + "\n")
    except PermissionError as exc:
        raise ConfigError(
            f"the guard mode cannot be kept in {folder.name}: {exc}; make it private with chmod 700 on that directory"
        ) from exc


def run_install(ctx: LocalContext, args: argparse.Namespace) -> int:
    given = Path(args.settings) if args.settings else ctx.home / ".claude" / "settings.json"
    target = given.resolve()  # a settings.json that is a symlink into a dotfiles repo stays a symlink
    probe_command, guard_command = hook_command(args, "probe"), hook_command(args, "guard")
    if args.guard_mode and not ctx.dry_run:
        write_mode(ctx, args.guard_mode)  # first: a refused config directory must leave settings.json untouched
    changed = install_settings(target, probe_command, guard_command, ctx.dry_run)
    if not changed:
        ctx.say(f"already installed in {given}: nothing changed")
    elif ctx.dry_run:
        ctx.say(f"dry run: would add the SessionStart probe and the PreToolUse (Agent and Bash) guard to {given}")
    else:
        ctx.say(f"installed the SessionStart probe and the PreToolUse (Agent and Bash) guard in {given}")
    if args.guard_mode and not ctx.dry_run:
        ctx.say(f"guard mode: {args.guard_mode}")
    ctx.say(
        f"The guard is in {read_mode(ctx.env)} mode. Start with warn, read `safo hooks status`, "
        "then switch with `safo hooks mode block`."
    )
    return EXIT_OK


def run_mode(ctx: LocalContext, args: argparse.Namespace) -> int:
    if ctx.dry_run:
        ctx.say(f"dry run: would set the guard mode to {args.value}")
        return EXIT_OK
    write_mode(ctx, args.value)
    what = "denies a dispatch that breaks a rule" if args.value == "block" else "reports a broken rule and allows it"
    ctx.say(f"guard mode: {args.value} ({what})")
    return EXIT_OK


def installed_form(ctx: LocalContext, args: argparse.Namespace) -> str:
    """Which form of the guard hook the settings file holds: new (safo-guard), legacy (`safo hooks guard`), mixed
    (both), absent, ineffective (a guard-shaped entry that would not run: wrong matcher or type, by the rule `install`
    uses), or unknown (the file cannot be read as settings). Read only."""
    given = Path(args.settings) if getattr(args, "settings", "") else ctx.home / ".claude" / "settings.json"
    try:
        found, problems = guard_forms(read_settings(given.resolve()))
    except (ConfigError, OSError):
        return "unknown (settings unreadable)"
    if problems:
        also = f"; another entry is effective: {' and '.join(sorted(found))}" if found else ""
        why = f"{', '.join(problems)}: the guard does not run{also}"
        return f"ineffective ({why}; fix the entry by hand, install refuses it)"
    if found == {"new"}:
        return "new (safo-guard)"
    if found == {"legacy"}:
        return "legacy (safo hooks guard; run `safo hooks install` to migrate)"
    return "mixed (both forms; run `safo hooks install` to migrate)" if found else "absent (run `safo hooks install`)"


def run_key_gate_active(ctx: LocalContext, args: argparse.Namespace) -> int:
    """Report whether the installed key gate is active without reading approvals."""
    try:
        doc = load_agents_for(ctx, args)
        count = dispatch_hooks.enrolled_key_count()
        method = dispatch_hooks.effective_method(doc.hooks, count)
        floor, _models = dispatch_hooks.approval_policy()
        if floor == "broker" and method in ("token", "key"):
            method = "broker"
        elif floor == "key" and method == "token":
            method = "key"
        if floor == "invalid":
            reason = "approval policy is invalid"
        elif method != "key":
            reason = "key method is not configured"
        elif not installed_form(ctx, args).startswith(("new ", "legacy ", "mixed ")):
            reason = "dispatch guard is not installed"
        elif count is None or count <= 0:
            reason = "key roster is unreadable or empty"
        else:
            output.write(sys.stdout, "key-gate-active: yes")
            return 0
    except Exception:
        reason = "key gate could not be checked"
    output.write(sys.stderr, f"key gate inactive: {reason}")
    return 1


def _antigravity_entries(path: Path) -> Iterator[tuple[str, Any, Any]]:
    """Antigravity groups handlers by namespace, with matcher groups only on PreToolUse."""
    for hooks in read_settings(path.resolve()).values():
        for event, mode in (("SessionStart", "session-start"), ("PreToolUse", "pre-tool"), ("Stop", "stop")):
            groups = hooks.get(event, [])
            if not isinstance(groups, list):
                raise ValueError
            for group in groups:
                entries = group.get("hooks") if event == "PreToolUse" else [group]
                if not isinstance(entries, list):
                    raise ValueError
                for entry in entries:
                    yield mode, group.get("matcher"), entry


def _antigravity_status(ctx: LocalContext, path: Path) -> None:
    """Check configured paths and timeout budgets without executing any hooks."""
    from safo import agyhook

    def missing_executables(shim: str, inner: str) -> set[str]:
        missing: set[str] = set()
        for cmd in (shim, inner):
            name = Path(cmd).name
            found = shutil.which(cmd, path=ctx.env.get("PATH", ""))
            if found is None:
                missing.add(name)
                continue
            executable = Path(found)
            # pipx links console scripts into PATH from the active SAFO environment.
            if executable.is_symlink() and executable.resolve(strict=True) != Path(sys.prefix).resolve() / "bin" / name:
                missing.add(name)
        return missing

    guards: list[str] = []
    missing: set[str] = set()
    missing_hint: set[str] = set()
    mismatch = hint = False
    try:
        for mode, matcher, entry in _antigravity_entries(path):
            command = entry.get("command", "")
            if not isinstance(command, str) or "safo-agy-hook" not in command:
                continue
            words = shlex.split(command)
            if not words:
                continue
            shim = Path(words[0])
            if shim.name != "safo-agy-hook":
                continue
            # Never enter configuration generation or inspect a tools directory from settings.
            if entry.get("type") != "command" or "--" not in words:
                raise ValueError
            options = agyhook.parse_argv(words[1:])
            if options.event != mode:
                raise ValueError
            outer = entry.get("timeout")
            valid = type(outer) in (int, float) and math.isfinite(outer) and options.timeout < outer
            mismatch |= not valid
            if mode != "pre-tool":
                continue
            guard = Path(options.guard_argv[0])
            if guard.name not in ("safo-guard", "safo-merge-hint"):
                continue
            if len(options.guard_argv) != 1 or not (guard.is_absolute() or guard.name == options.guard_argv[0]):
                raise ValueError
            if guard.name == "safo-guard":
                if matcher != ".*":
                    raise ValueError
                missing.update(missing_executables(words[0], options.guard_argv[0]))
                shown = outer if type(outer) in (int, float) else "invalid"
                guards.append(f"inner {options.timeout:g} s, outer {shown} s")
            elif matcher in ("run_command", ".*"):
                hint = True
                missing_hint.update(missing_executables(words[0], options.guard_argv[0]))
    except (ConfigError, OSError, ValueError, OverflowError, AttributeError, TypeError, RuntimeError):
        ctx.say("  guard hook: unknown (invalid or unreadable Antigravity settings)")
        ctx.say("  guard timeout: unknown")
        ctx.say("  merge hint: unknown")
        return
    if missing:
        ctx.say(f"  guard hook: missing executable ({', '.join(sorted(missing))})")
    else:
        ctx.say("  guard hook: installed (safo-agy-hook, safo-guard)" if guards else "  guard hook: absent")
    if mismatch:
        ctx.say("  guard timeout: MISMATCH (each shim timeout must be below its outer timeout)")
    elif guards:
        ctx.say(f"  guard timeout: ok ({', '.join(guards)})")
    else:
        ctx.say("  guard timeout: unknown (no guard entry)")
    if missing_hint:
        ctx.say(f"  merge hint: missing executable ({', '.join(sorted(missing_hint))})")
    else:
        ctx.say(f"  merge hint: {'installed' if hint else 'absent'}")


def _claude_status(ctx: LocalContext, args: argparse.Namespace) -> None:
    ctx.say(f"  guard hook: {installed_form(ctx, args)}")
    given = Path(args.settings) if getattr(args, "settings", "") else ctx.home / ".claude" / "settings.json"
    try:
        _matches, text = guard_timeout_report(read_settings(given.resolve()), ctx.env)
        ctx.say(f"  guard timeout: {text}")
    except (ConfigError, OSError, AttributeError, TypeError):
        ctx.say("  guard timeout: unknown (settings unreadable)")
    try:
        settings = read_settings(given.resolve())
        groups = settings.get("hooks", {}).get("PreToolUse", [])
        installed = any(
            group.get("matcher") == "Bash"
            and any(
                entry.get("type") == "command"
                and isinstance(entry.get("command"), str)
                and merge_hint_signature(entry["command"]) is not None
                for entry in group.get("hooks", [])
                if isinstance(entry, dict)
            )
            for group in groups
            if isinstance(group, dict)
        )
        ctx.say(f"  merge hint: {'installed' if installed else 'absent'}")
    except (ConfigError, OSError, AttributeError, TypeError):
        ctx.say("  merge hint: unknown (settings unreadable)")


def _hook_status(ctx: LocalContext, args: argparse.Namespace) -> None:
    client = getattr(args, "client", "auto")
    if client == "claude":
        _claude_status(ctx, args)
        return
    if getattr(args, "settings", ""):
        path = Path(args.settings)
        if client == "antigravity" or (client == "auto" and path.name == "hooks.json"):
            _antigravity_status(ctx, path)
        else:
            _claude_status(ctx, args)
        return
    # First existing Antigravity file wins, even when unreadable. Auto also reports Claude below.
    candidates = (
        Path.cwd() / ".agents/hooks.json",
        ctx.home / ".agents/hooks.json",
        ctx.home / ".gemini/antigravity-cli/hooks.json",
        ctx.home / ".gemini/config/hooks.json",
        ctx.home / ".gemini/config/plugins/safo/hooks.json",
    )
    detected = next((p for p in candidates if os.path.lexists(p)), None)
    if client == "antigravity" or detected is not None:
        ctx.say("  client: antigravity")
        _antigravity_status(ctx, detected or candidates[2])
        if client == "antigravity" or not os.path.lexists(ctx.home / ".claude" / "settings.json"):
            return
        ctx.say("  client: claude")
    _claude_status(ctx, args)


def run_status(ctx: LocalContext, args: argparse.Namespace) -> int:
    since = getattr(args, "since", "")
    repo = getattr(args, "repo", "")
    rule = getattr(args, "rule", "")
    as_json = bool(getattr(args, "as_json", False))
    client = getattr(args, "client", "auto")
    windowed = bool(since or repo or rule or as_json or client == "codex")

    if windowed:
        from safo import trace

        window_summary = trace.summarize_hooks_window(
            ctx.env,
            now=ctx.now,
            since=since,
            client=client,
            repo=repo,
            rule=rule,
        )
        if as_json:
            approval_info: dict[str, Any]
            approval_broker_info: dict[str, Any] | None = None
            try:
                doc = load_agents_for(ctx, args)
                count = dispatch_hooks.enrolled_key_count()
                floor, _ = dispatch_hooks.approval_policy()
                method = dispatch_hooks.effective_method(doc.hooks, count)
                downgrade = (floor == "broker" and method in ("token", "key")) or (floor == "key" and method == "token")
                if downgrade:
                    method = floor
                approval_info = {
                    "method": method,
                    "floor": floor,
                    "keys": count,
                    "downgrade": downgrade,
                }
                if method == "broker" or floor == "broker":
                    present = approvalbroker_client.socket_available(
                        dispatch_hooks.APPROVAL_BROKER_SOCKET, expected_uid=0
                    )
                    approval_broker_info = {
                        "partial_gate": True,
                        "socket_present": present,
                    }
            except (OSError, ValueError, ConfigError):
                approval_info = {"method": "unknown", "floor": "unknown", "keys": None, "downgrade": False}
            db_cfg = denialbreaker.parse_config(ctx.env)
            denial_breaker_info: dict[str, Any] = {
                "mode": db_cfg.mode,
                "streak": db_cfg.streak,
                "window_denials": db_cfg.window_denials,
                "window": db_cfg.window,
            }
            backends = list(configured_runner_backends(ctx.env))
            r_state, r_details = probe_runner_detail(ctx.env)
            last_job = latest_runner_job(ctx.env)
            from safo import heavy

            heavy_found = heavy.machine_offload(ctx.env)
            payload: dict[str, Any] = {
                **window_summary,
                "approval": approval_info,
                "denial_breaker": denial_breaker_info,
                "heavy_mode": {"mode": heavy_found.mode, "source": heavy_found.source},
                "runner": {
                    "backends": backends,
                    "probe": r_state,
                    "details": list(r_details),
                    "last_job": last_job or None,
                },
            }
            if approval_broker_info is not None:
                payload["approval_broker"] = approval_broker_info
            ctx.say(trace.format_json_payload("safo hooks status", payload, now=ctx.now, ok=True))
            return EXIT_OK
        for line in trace.render_hooks_window_lines(window_summary):
            ctx.say(line)
    else:
        for line in guard_lines(ctx.env):
            ctx.say(line)
    try:
        doc = load_agents_for(ctx, args)
        count = dispatch_hooks.enrolled_key_count()
        floor, _ = dispatch_hooks.approval_policy()
        method = dispatch_hooks.effective_method(doc.hooks, count)
        downgrade = (floor == "broker" and method in ("token", "key")) or (floor == "key" and method == "token")
        if downgrade:
            method = floor
        ctx.say(
            f"  approval: method={method} floor={floor} keys={count if count is not None else 'unknown'} "
            f"downgrade={'yes' if downgrade else 'no'}"
        )
        if method == "broker" or floor == "broker":
            present = approvalbroker_client.socket_available(dispatch_hooks.APPROVAL_BROKER_SOCKET, expected_uid=0)
            ctx.say(f"  approval broker: PARTIAL GATE (socket={'present' if present else 'absent'})")
    except (OSError, ValueError, ConfigError):
        ctx.say("  approval: method=unknown floor=unknown keys=unknown downgrade=no")
    db_cfg = denialbreaker.parse_config(ctx.env)
    ctx.say(
        f"  denial breaker: mode={db_cfg.mode} streak={db_cfg.streak} window={db_cfg.window_denials}/{db_cfg.window}"
    )
    if client == "codex":
        ctx.say("  client: codex")
    else:
        _hook_status(ctx, args)
    backends = configured_runner_backends(ctx.env)
    ctx.say(f"  runner backends: {', '.join(backends) if backends else 'none'}")
    r_state, r_details = probe_runner_detail(ctx.env)
    detail_suffix = f" ({', '.join(r_details)})" if r_details else ""
    ctx.say(f"  runner probe: {r_state}{detail_suffix}")
    from safo import heavy

    offload = heavy.machine_offload(ctx.env)
    detail = f" ({offload.detail})" if offload.invalid else ""
    ctx.say(f"  heavy-work mode: {offload.mode} [{offload.source}]{detail}")
    last_job = latest_runner_job(ctx.env)
    ctx.say(f"  runner last job: {last_job or 'none'}")
    # No session supplied: report unknown; never pick another session's cached state.
    if not args.session:
        ctx.say("  local LLM probe: unknown (supply --session and matching --agents)")
        return EXIT_OK
    try:
        doc = load_agents_for(ctx, args)
        folder = state_dir(ctx.env)
        state = read_state(state_path(folder, args.session, doc)) if folder else None
        health = state_health(state, doc.hooks.max_state_age_seconds, ctx.now.timestamp())
    except (OSError, ValueError, ConfigError):
        state, health = None, "unknown"
    if health == "healthy" and state is not None:
        minutes = int((ctx.now.timestamp() - state["ts"]) // 60)
        ctx.say(
            f"  local LLM probe: {'reachable' if state['reachable'] else 'unreachable'}, {minutes} min ago (healthy)"
        )
    else:
        issue = (
            "expired" if health == "stale" else ("future/clock rollback" if state is not None else "missing or invalid")
        )
        ctx.say(f"  local LLM probe: {health} ({issue}; local-step rule disabled)")
    return EXIT_OK


def run_capture_status(ctx: LocalContext, args: argparse.Namespace) -> int:
    report = guardcapture.status(load_agents_for(ctx, args).guard_capture.directory)
    ctx.say(report.render())
    return EXIT_OK


def run_capture_wipe(ctx: LocalContext, args: argparse.Namespace) -> int:
    directory = load_agents_for(ctx, args).guard_capture.directory
    if ctx.dry_run:
        ctx.say(f"dry run: would wipe guard capture in {directory}")
        return EXIT_OK
    removed = guardcapture.wipe(directory)
    noun = "file" if removed == 1 else "files"
    ctx.say(f"removed {removed} capture {noun}; no command text was printed")
    return EXIT_OK


def run_breaker_reset(ctx: LocalContext, args: argparse.Namespace) -> int:
    """Reset the denial circuit breaker for one session (interactive human terminal `--session` only).

    Piped stdin reset is intentionally unsupported so a non-TTY agent Bash tool cannot forge a reset event. Trust
    boundary (docs/design/denial-circuit-breaker.md): denialbreaker is a same-user brake against confused or
    retry-looping agents; root-owned approvalbroker provides the OS privilege boundary.
    """
    folder = denialbreaker.state_folder(ctx.env)
    if folder is None:
        return 1
    sid = (getattr(args, "session", "") or "").strip()
    if not sid:
        ctx.say("safo hooks breaker-reset: --session SESSION_ID is required on an interactive terminal")
        return 1
    stream = ctx.stdin if ctx.stdin is not None else sys.stdin
    try:
        is_tty = bool(stream.isatty())
    except (AttributeError, OSError, ValueError):
        is_tty = False
    if not is_tty:
        ctx.say("safo hooks breaker-reset: requires an interactive terminal")
        return 1
    diag = denialbreaker.reset(folder, sid)
    ctx.say(f"denial breaker reset: {diag or 'ok'}")
    return EXIT_OK if not diag else 1


ACTIONS: dict[str, Callable[[LocalContext, argparse.Namespace], int]] = {
    "install": run_install,
    "probe": run_probe,
    "guard": guard_process,
    "stop": run_stop,
    "mode": run_mode,
    "status": run_status,
    "key-gate-active": run_key_gate_active,
    "capture-status": run_capture_status,
    "capture-wipe": run_capture_wipe,
    "breaker-reset": run_breaker_reset,
}


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    return ACTIONS[args.action](ctx, args)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    sub = parser.add_subparsers(dest="action", required=True)
    install = sub.add_parser("install", help="add the probe and the guard to a Claude Code settings.json")
    add_agents_arguments(install)
    install.add_argument("--settings", default="", help="the settings file (default: ~/.claude/settings.json)")
    install.add_argument(
        "--mode", dest="guard_mode", choices=MODES, default="", help="also set the guard mode (default: leave it)"
    )
    install.add_argument(
        "--command",
        default="safo",
        help="how the hooks run safo: safo, python3 -m safo, or the absolute path of a safo executable (default: safo)",
    )
    probe = sub.add_parser("probe", help="SessionStart hook: is the local LLM reachable?")
    add_agents_arguments(probe)
    stop = sub.add_parser("stop", help="Stop hook: warn when a final message relays 'not found' with no web search")
    add_agents_arguments(stop)
    guard_help = "PreToolUse hook on the Agent and Bash tools: check the brief, or a foreground wait (JSON on stdin)"
    guard_parser = sub.add_parser("guard", help=guard_help, description=guard_help)
    add_agents_arguments(guard_parser)
    mode = sub.add_parser("mode", help="warn (report) or block (deny) a dispatch that breaks a rule")
    mode.add_argument("value", choices=MODES)
    status = sub.add_parser("status", help="the guard mode, the installed hook form and retained counts")
    add_agents_arguments(status)
    status.add_argument("--client", choices=("auto", "claude", "antigravity", "codex"), default="auto")
    status.add_argument("--settings", default="", help="inspect a specific settings.json or hooks.json")
    status.add_argument("--session", default="", help="session identity for the matching probe state")
    status.add_argument("--since", default="", help="window filter (e.g. 24h, 7d, 2w, or ISO-8601 timestamp)")
    status.add_argument("--repo", default="", help="filter guard log rows by repository (owner/name)")
    status.add_argument("--rule", default="", help="filter guard log rows flagging this rule name")
    status.add_argument("--json", dest="as_json", action="store_true", help="emit one uniform ASCII JSON object line")
    key_gate = sub.add_parser("key-gate-active", help="check whether the key dispatch gate is active")
    add_agents_arguments(key_gate)
    key_gate.add_argument("--settings", default="", help="the settings file to inspect")
    capture_status = sub.add_parser("capture-status", help="print capture file, record and byte counts only")
    add_agents_arguments(capture_status)
    capture_wipe = sub.add_parser("capture-wipe", help="delete all retained guard command capture files")
    add_agents_arguments(capture_wipe)
    breaker_reset = sub.add_parser(
        "breaker-reset", help="reset denial circuit breaker state for a session (interactive terminal only)"
    )
    breaker_reset.add_argument("--session", default="", help="session identity to reset")


register_local(
    LocalMode("hooks", "enforce the routing rules in Claude Code (session probe, dispatch guard)", add_arguments, run)
)
