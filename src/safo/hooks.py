# SPDX-License-Identifier: Apache-2.0
"""Claude Code hooks that enforce the routing rules: a session probe and a dispatch guard.

The probe runs when a session starts. It asks every Ollama endpoint in agents.yaml which models are loaded (two short
GETs, never a generate), saves the answer and tells the session whether the local LLM is reachable. The guard runs
before every Agent tool call and checks the brief against the rules in agents.yaml: an explicit model, the approval
token for a model that needs the maintainer's OK, and, while the local LLM is reachable, a named local step or a stated
reason for none.

A hook must never break the session it serves, so every function the guard calls either returns a verdict or the caller
fails open. The log records the verdict and never the brief, the description or any other prompt text.
"""

from __future__ import annotations

import contextlib
import dataclasses
import datetime as dt
import hashlib
import json
import os
import re
import selectors
import shlex
import signal
import stat
import subprocess
import threading
import time
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from safo import gemini, geminisign, keyapproval, pace, paceroute, tracking
from safo.agentsfile import CLOUD_DATA_CLASSES, DATA_CLASSES, Agent, AgentsFile, Endpoint, Hooks
from safo.bounded import loads
from safo.cyber_tier import may_use_cyber_tier, names_cyber_tier
from safo.errors import ConfigError
from safo.geminibrief import GEMINI_MATERIAL, GEMINI_PAID, ApprovalCheck, TermsSource, findings
from safo.guardlog import (
    APPEND_LOCK_TIMEOUT,
    FILE_CAP,
    RECORD_CAP,
    bounded_read,
    ensure_dir,
    file_lock,
    finite_time,
    trusted_dir,
    valid_record,
)
from safo.guardlog import (
    write_text as write_text,
)
from safo.ollama import (
    MAX_PROBE_RETRIES,
    MAX_PROBE_RETRY_DELAY,
    MIN_RETRY_REMAINING_SECONDS,
    Probe,
    jittered_delay,
    probe,
)
from safo.ollama import probe as _ollama_probe

AGENT_TOOLS = ("Agent", "Task")  # the tool is Agent today and was called Task before
BASH_TOOL = "Bash"  # the lead-never-waits rule watches this tool
GUARD_MATCHER = "Agent|Task|Bash"
LEGACY_GUARD_MATCHERS = ("Agent|Task",)  # what earlier installs wrote; a rerun of install moves them to GUARD_MATCHER
FORK_TYPES = ("fork",)  # a fork inherits its parent's model, so it has none to name
LOG_LIMIT_BYTES = 4 * 1024 * 1024  # past this the log moves to log.jsonl.1 and starts again
PROBE_TIMEOUT_SECONDS = 15
# Headroom reserved inside PROBE_TIMEOUT_SECONDS so run_probe always finishes state persistence, repository binding,
# pruning, and SessionStart JSON output before the host hook timeout fires. run_probe executes the Ollama probe and
# any configured SAFO_RUNNER_STATUS command concurrently inside this same PROBE_WALL_SECONDS (12 s) wall ceiling
# (with runner timeout plus cleanup grace capped inside PROBE_WALL_SECONDS, at most 8 s + 2 s = 10 s). A single fresh
# SessionStart probe therefore absorbs transient switchovers up to PROBE_WALL_SECONDS (12 s); longer switchovers
# (e.g. 15 s) fail closed on a fresh startup rather than risking host termination without saved state, while
# established sessions can opt into `hooks.probe_failure_threshold >= 2` to bridge a single failed probe until the
# next probe or lazy reprobe recovers.
PROBE_WALL_MARGIN_SECONDS = 3.0
PROBE_WALL_SECONDS = float(PROBE_TIMEOUT_SECONDS) - PROBE_WALL_MARGIN_SECONDS
GUARD_MARGIN_SECONDS = 2  # the guard's own deadline falls this much before the host's, so its decision is written
# The host gives the guard hook this long (the installed settings.json hook `timeout` must be this value). Room for
# one lazy re-probe (two requests per endpoint at REPROBE_TIMEOUT_SECONDS) and, for a one-shot exemption, a key
# touch of up to 15 s (safo.exemptions.TOUCH_SECONDS): the owner's decision of 2026-12-14 raised it from 10 s.
GUARD_TIMEOUT_SECONDS = 20
# What the guard assumes the host gives it until it is told otherwise: the timeout the installers wrote before the
# raise to 20. The installed entry (settings.json) says so with `env.SAFO_GUARD_TIMEOUT`, next to its `timeout`, so a
# guard run under an old 10 s entry never plans a 15 s key touch it would be killed in the middle of.
OLD_GUARD_TIMEOUT_SECONDS = 10
GUARD_TIMEOUT_ENV = "SAFO_GUARD_TIMEOUT"
HINT_TIMEOUT_SECONDS = 10  # the merge hint is a quick check; it keeps the timeout it always had


def installed_guard_timeout(env: Mapping[str, str]) -> int:
    """The hook timeout the installed entry declares: SAFO_GUARD_TIMEOUT as a whole number from 1 to 60, else the old
    10 s. Anything else (empty, signed, fractional, non-ASCII digits, out of range) is not believed."""
    raw = env.get(GUARD_TIMEOUT_ENV, "")
    if re.fullmatch(r"[0-9]{1,2}", raw.strip()) is None:
        return OLD_GUARD_TIMEOUT_SECONDS
    value = int(raw.strip())
    return value if 1 <= value <= 60 else OLD_GUARD_TIMEOUT_SECONDS


REPROBE_INTERVAL_SECONDS = 60  # a stale state is refreshed at most this often per session and configuration
REPROBE_TIMEOUT_SECONDS = 1.5  # per request; the guard sits in front of every dispatch, so this stays short
REPROBE_SLACK_SECONDS = 0.25  # a re-probe is cut off at twice its per-request timeout plus this
CONFIG_REPROBE_TIMEOUT_SECONDS = 3.0  # per request, once per new configuration: two requests fit the guard's deadline

NO_MODEL = "no-model"
APPROVAL = "approval"
NO_LOCAL_STEP = "no-local-step"
LOCAL_ONLY = "local-only"
UNKNOWN_MODEL = "unknown-model"
NO_ISSUE = "no-issue"  # the brief names no tracking item (or an unusable one)
ISSUE_UNUSABLE = "issue-unusable"  # the item does not exist or is closed
ISSUE_UNVERIFIED = "issue-unverified"  # the item could not be looked up
LEAD_WAITS = "lead-waits"  # a lead session's foreground Bash call waits (gh run watch, a polling loop, a long sleep)
RESEARCH_ROUTE = "research-route"  # a research brief goes to an agent type that cannot search (warn only)
RESEARCH_LADDER = "research-ladder"  # a research brief names no `research:` ladder (warn only)
RULES = (
    NO_MODEL,
    UNKNOWN_MODEL,
    APPROVAL,
    NO_LOCAL_STEP,
    LOCAL_ONLY,
    NO_ISSUE,
    ISSUE_UNUSABLE,
    ISSUE_UNVERIFIED,
    LEAD_WAITS,
    RESEARCH_ROUTE,
    RESEARCH_LADDER,
    GEMINI_PAID,
    GEMINI_MATERIAL,
    paceroute.PACE_ROUTE,
)
# Privacy and approval rules deny in every guard mode, including warn.
ALWAYS_BLOCK = (LOCAL_ONLY, GEMINI_PAID, GEMINI_MATERIAL, "approval-unavailable", "approval-required")
# These never deny, block mode included: they warn until a week of measurements says otherwise (#353).
WARN_ONLY = (RESEARCH_ROUTE, RESEARCH_LADDER)
NO_SEARCH_TYPES = ("implementer", "reviewer", "adversarial-reviewer", "transcriber")  # named in the message only
RESEARCH_LINE = re.compile(
    r"(?im)^[ \t>*-]*research:[ \t]*(?!n/a\b)(\S.{3,})$"
)  # a value of at least 4 characters; n/a needs its reason
LADDER_TEXT = (
    "research-ladder: this brief asks for a fact about a vendor, product, standard or document but has no `research:` "
    "line. Name the ladder it follows: prior art (memory, docs), the vendor page itself, a web search with the exact "
    'query, an archive or second source, then the live system. A claim may be reported "not found" only after at '
    "least two distinct web search queries, each listed in the report (`query:` lines). Or write "
    "`research: n/a - <why>`"
)


# -- the probe -------------------------------------------------------------------------------------


def _probe_endpoint_with_retry(
    endpoint: Endpoint,
    probe_one: Callable[[Endpoint], Probe],
    *,
    retries: int,
    retry_delay: float,
    deadline: float,
    sleep: Callable[[float], None],
    clock: Callable[[], float],
) -> Probe:
    """Run one endpoint probe with bounded transient retries strictly inside `deadline`."""
    if isinstance(retries, bool) or not isinstance(retries, int) or not 0 <= retries <= MAX_PROBE_RETRIES:
        raise ValueError(f"retries must be an integer from 0 to {MAX_PROBE_RETRIES}")
    if (
        isinstance(retry_delay, bool)
        or not isinstance(retry_delay, int | float)
        or not finite_time(retry_delay)
        or not 0.0 <= float(retry_delay) <= MAX_PROBE_RETRY_DELAY
    ):
        raise ValueError(f"retry_delay must be a finite number from 0 to {MAX_PROBE_RETRY_DELAY}")
    if probe_one is _ollama_probe:
        return _ollama_probe(
            endpoint,
            retries=retries,
            retry_delay=float(retry_delay),
            deadline=deadline,
            sleep=sleep,
            clock=clock,
        )
    last = Probe(endpoint.id, endpoint.url, False, error="TimeoutError", attempts=1, transient=True)
    for attempt in range(1, retries + 2):
        if attempt > 1 and deadline - clock() <= 0.0:
            return last
        result = probe_one(endpoint)
        attempts = max(result.attempts, attempt)
        if result.reachable or not result.transient or attempt > retries:
            return dataclasses.replace(result, attempts=attempts) if attempts != result.attempts else result
        last = dataclasses.replace(result, attempts=attempts) if attempts != result.attempts else result
        delay = jittered_delay(float(retry_delay), attempt - 1)
        left = deadline - clock()
        if left <= MIN_RETRY_REMAINING_SECONDS:
            return last
        delay = min(delay, max(0.0, left - MIN_RETRY_REMAINING_SECONDS))
        if delay > 0.0:
            sleep(delay)
    return last


def probe_all(
    doc: AgentsFile,
    probe_one: Callable[[Endpoint], Probe] = probe,
    wait: float | None = None,
    *,
    retries: int | None = None,
    retry_delay: float | None = None,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> list[tuple[Endpoint, Probe]]:
    """Every endpoint asked at once, so a session start waits for the slowest one and not for the sum.

    Each endpoint gets bounded transient retries (`doc.hooks.probe_retries` with jittered delay) under a hard outer
    wall limit (`wait`, or `PROBE_WALL_SECONDS` when `wait` is None). Any worker still unanswered when the outer
    deadline arrives is left behind as a daemon thread and counts as a transient timeout, so a slow-drip endpoint
    cannot push SessionStart past its hook timeout.
    """
    endpoints = [e for a in doc.agents for e in a.endpoints]
    if not endpoints:
        return []
    outer_wait = PROBE_WALL_SECONDS if wait is None else wait
    if (
        isinstance(outer_wait, bool)
        or not isinstance(outer_wait, int | float)
        or not finite_time(outer_wait)
        or outer_wait <= 0.0
    ):
        raise ValueError("wait must be a positive finite number")
    max_retries = doc.hooks.probe_retries if retries is None else retries
    base_delay = doc.hooks.probe_retry_delay_seconds if retry_delay is None else retry_delay
    retry_deadline = clock() + float(outer_wait)

    def run_one(endpoint: Endpoint) -> Probe:
        return _probe_endpoint_with_retry(
            endpoint,
            probe_one,
            retries=max_retries,
            retry_delay=base_delay,
            deadline=retry_deadline,
            sleep=sleep,
            clock=clock,
        )

    answers: list[Probe | None] = [None] * len(endpoints)

    def work(index: int) -> None:
        try:
            answers[index] = run_one(endpoints[index])
        except Exception:
            answers[index] = Probe(endpoints[index].id, endpoints[index].url, False, error="error")

    workers = [threading.Thread(target=work, args=(i,), daemon=True) for i in range(len(endpoints))]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(max(0.0, retry_deadline - clock()))
    return [
        (e, a or Probe(e.id, e.url, False, error="timeout", transient=True))
        for e, a in zip(endpoints, answers, strict=True)
    ]


def _previous_last_seen(previous: Mapping[str, Any] | None) -> float | None:
    if not isinstance(previous, Mapping):
        return None
    cand = previous.get("last_seen")
    if isinstance(cand, int | float) and not isinstance(cand, bool) and finite_time(cand):
        return float(cand)
    ts = previous.get("ts")
    if (
        previous.get("reachable") is True
        and isinstance(ts, int | float)
        and not isinstance(ts, bool)
        and finite_time(ts)
    ):
        return float(ts)
    return None


def _previous_failures(previous: Mapping[str, Any] | None) -> int:
    if not isinstance(previous, Mapping):
        return 0
    raw = previous.get("consecutive_failures")
    return raw if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 0 else 0


def probe_state(
    results: list[tuple[Endpoint, Probe]],
    when: float,
    *,
    previous: Mapping[str, Any] | None = None,
    failure_threshold: int = 1,
    max_state_age: int | None = None,
) -> dict[str, Any]:
    """What the guard needs later. Reachable means a general endpoint answered; a guard-only server is not routed to.

    Records `last_seen`, `retries`, and `consecutive_failures` without endpoint labels or hostnames. When
    `failure_threshold > 1`, an already-reachable fresh state absorbs transient failed probes until consecutive
    failures reach the threshold or `last_seen` ages past `max_state_age`.
    """
    rows = [{"general": "general" in e.roles, "reachable": p.reachable} for e, p in results]
    raw_reachable = any(r["general"] and r["reachable"] for r in rows)
    retries = sum(max(0, p.attempts - 1) for _, p in results)
    prev_last_seen = _previous_last_seen(previous)
    prev_failures = _previous_failures(previous)
    prev_reachable = isinstance(previous, Mapping) and previous.get("reachable") is True

    if raw_reachable:
        reachable = True
        last_seen: float | None = when
        consecutive_failures = 0
    else:
        consecutive_failures = prev_failures + 1
        last_seen = prev_last_seen
        general_probes = [p for e, p in results if "general" in e.roles]
        transient_failure = bool(general_probes) and all(p.transient for p in general_probes)
        threshold_ok = (
            isinstance(failure_threshold, int) and not isinstance(failure_threshold, bool) and failure_threshold > 1
        )
        within_age = (
            finite_time(when)
            and prev_last_seen is not None
            and when >= prev_last_seen
            and (max_state_age is None or (when - prev_last_seen) <= max_state_age)
        )
        reachable = (
            transient_failure
            and threshold_ok
            and prev_reachable
            and consecutive_failures < failure_threshold
            and within_age
        )

    return {
        "ts": when,
        "reachable": reachable,
        "last_seen": last_seen,
        "retries": retries,
        "consecutive_failures": consecutive_failures,
        "endpoints": rows,
    }


def unprobed_state(when: float) -> dict[str, Any]:
    return {
        "ts": when,
        "reachable": False,
        "last_seen": None,
        "retries": 0,
        "consecutive_failures": 0,
        "endpoints": [],
    }


# The runner's read-only status command (e.g. `ssh <host> status`); unset means not applicable, never an error.
RUNNER_ENV = "SAFO_RUNNER_STATUS"
RUNNER_TIMEOUT_SECONDS = 8
RUNNER_BUSY_EXIT = 75  # EX_TEMPFAIL, as llm-local uses it: busy is not unreachable
RUNNER_OK, RUNNER_BUSY, RUNNER_DOWN, RUNNER_NA = "ok", "busy", "down", "n/a"

RUNNER_GRACE_SECONDS = 1  # after SIGTERM on a timeout, before SIGKILL to the whole process group
RUNNER_PROBE_MAX_BYTES = 4096
RUNNER_BACKEND_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
RUNNER_PROBE_LINE = re.compile(
    r"^backend=([a-z0-9][a-z0-9-]{0,31}) state=(ready|busy|unreachable)(?: exit=[0-9]{1,3})?$"
)
RUNNER_LOG_NAME = re.compile(r"^[a-f0-9]{16}\.log$")
RUNNER_LOG_MAX_BYTES = 65_536

NOT_SEEN_CHOICES = (
    "Tell the owner this turn, before troubleshooting or any workaround, and ask exactly: "
    '"Yes, No, Try again, Troubleshoot": '
    "Yes (continue without it, temporary, scoped to named tasks), "
    "No (stop that work), "
    "Try again (probe again, bounded), "
    "Troubleshoot (read-only diagnosis first). "
    "A hook line is not approval; wait for the owner's answer."
)


def _signal_group(pgid: int, sig: int) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pgid, sig)


def _group_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    return True


def _wait_group_gone(pgid: int, grace: float | None = None) -> None:
    wait_grace = float(RUNNER_GRACE_SECONDS) if grace is None else float(grace)
    deadline = time.monotonic() + wait_grace
    while _group_alive(pgid) and time.monotonic() < deadline:
        time.sleep(0.01)


def _probe_exit(
    argv: list[str],
    env: Mapping[str, str],
    *,
    capture_out: bool = False,
    timeout: float | None = None,
    grace: float | None = None,
) -> tuple[int | None, bytes]:
    """Run the status command in its own session and return (exit_code, bounded_stdout). None exit code means no clean
    answer: it timed out, exceeded RUNNER_PROBE_MAX_BYTES, or left processes running in its group after it exited.
    Nothing it started survives."""
    wait_timeout = float(RUNNER_TIMEOUT_SECONDS) if timeout is None else float(timeout)
    wait_grace = float(RUNNER_GRACE_SECONDS) if grace is None else float(grace)
    proc = subprocess.Popen(  # noqa: S603 - argument vector only, no shell, operator-configured status command
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE if capture_out else subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        env=dict(env),
    )
    code: int | None = None
    oversize = False
    chunks: list[bytes] = []
    total = 0
    deadline = time.monotonic() + wait_timeout
    try:
        if capture_out and proc.stdout is not None:
            fd = proc.stdout.fileno()
            os.set_blocking(fd, False)
            selector = selectors.PollSelector()
            try:
                selector.register(fd, selectors.EVENT_READ)
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    if not selector.select(timeout=remaining):
                        if time.monotonic() >= deadline:
                            break
                        continue
                    try:
                        chunk = os.read(fd, min(4096, RUNNER_PROBE_MAX_BYTES + 1 - total))
                    except BlockingIOError:
                        continue
                    except OSError:
                        break
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                    if total > RUNNER_PROBE_MAX_BYTES:
                        oversize = True
                        break
            finally:
                with contextlib.suppress(Exception):
                    selector.close()
                with contextlib.suppress(OSError):
                    proc.stdout.close()
        if oversize:
            _signal_group(proc.pid, signal.SIGTERM)
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=wait_grace)
        else:
            remaining = deadline - time.monotonic()
            if remaining > 0:
                try:
                    code = proc.wait(timeout=remaining)
                except subprocess.TimeoutExpired:
                    _signal_group(proc.pid, signal.SIGTERM)
                    with contextlib.suppress(subprocess.TimeoutExpired):
                        proc.wait(timeout=wait_grace)
            else:
                _signal_group(proc.pid, signal.SIGTERM)
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(timeout=wait_grace)
    finally:
        if proc.stdout is not None:
            with contextlib.suppress(OSError):
                proc.stdout.close()
        left_running = _group_alive(proc.pid)  # the leader is gone; anything it left in the group is still there
        _signal_group(proc.pid, signal.SIGKILL)
        proc.wait()  # reap the leader
        _wait_group_gone(proc.pid, wait_grace)  # SIGKILL lands asynchronously: wait, bounded, for the group to empty
    if code is None or left_running or oversize:
        return None, b""
    return code, b"".join(chunks)


def configured_runner_backends(env: Mapping[str, str]) -> list[str]:
    """Read backend names from an owner-only ~/.config/ra-remote/backends/order file; empty if absent or unsafe."""
    home = env.get("HOME", "")
    if not home or not os.path.isabs(home):
        return []
    home_path = Path(home)
    cfg_dir = home_path / ".config"
    ra_dir = cfg_dir / "ra-remote"
    be_dir = ra_dir / "backends"
    order = be_dir / "order"
    uid = os.geteuid()
    for folder in (home_path, cfg_dir, ra_dir, be_dir):
        try:
            st = os.stat(folder)
        except OSError:
            return []
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != uid or (st.st_mode & 0o022):
            return []
    try:
        lst = os.lstat(order)
        if not stat.S_ISREG(lst.st_mode) or lst.st_uid != uid or (lst.st_mode & 0o7177):
            return []
        fd = os.open(order, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            fst = os.fstat(fd)
            if (fst.st_dev, fst.st_ino) != (lst.st_dev, lst.st_ino) or fst.st_size > RUNNER_PROBE_MAX_BYTES:
                return []
            raw = os.read(fd, RUNNER_PROBE_MAX_BYTES)
        finally:
            os.close(fd)
    except OSError:
        return []
    names: list[str] = []
    for line in raw.decode("utf-8", "replace").splitlines():
        cleaned = line.split("#", 1)[0].strip()
        if not cleaned:
            continue
        if not RUNNER_BACKEND_NAME.fullmatch(cleaned) or cleaned in names or len(names) >= 8:
            return []
        names.append(cleaned)
    return names


def _parse_probe_backends(raw: bytes) -> list[str]:
    found: list[str] = []
    for line in raw.decode("utf-8", "replace").splitlines():
        m = RUNNER_PROBE_LINE.fullmatch(line.strip())
        if m:
            found.append(f"{m.group(1)}={m.group(2)}")
            if len(found) >= 8:
                break
    return found


def _resolve_on_path(binary: str, env: Mapping[str, str]) -> str | None:
    if os.path.isabs(binary):
        return binary if os.path.isfile(binary) and os.access(binary, os.X_OK) else None
    for entry in env.get("PATH", "").split(os.pathsep):
        if os.path.isabs(entry):
            cand = os.path.join(entry, binary)
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return cand
    return None


def probe_runner_detail(env: Mapping[str, str], *, max_wall: float | None = None) -> tuple[str, list[str]]:
    """Probe the configured runner (via SAFO_RUNNER_STATUS, else auto-detected ra-remote --probe when
    ~/.config/ra-remote/backends/order exists) and return (status, [backend=state, ...]). When `max_wall` is given,
    both command timeout and SIGTERM/SIGKILL cleanup grace are bounded so the full call completes inside `max_wall`."""
    raw_cmd = env.get(RUNNER_ENV, "")
    try:
        argv = shlex.split(raw_cmd)
    except ValueError:
        return RUNNER_DOWN, []  # configured, but not a command we can run
    auto_probe = False
    wall_end: float | None = None
    if max_wall is not None:
        if isinstance(max_wall, bool) or not isinstance(max_wall, int | float) or not finite_time(max_wall):
            raise ValueError("max_wall must be a non-negative finite number")
        wall_end = time.monotonic() + float(max_wall)
    if not argv:
        if not configured_runner_backends(env):
            return RUNNER_NA, []
        ra_remote = _resolve_on_path("ra-remote", env)
        if ra_remote is None:
            return RUNNER_NA, []
        argv = [ra_remote, "--probe"]
        auto_probe = True
    elif not os.path.isabs(argv[0]):
        found = _resolve_on_path(argv[0], env)
        if found is not None:
            argv[0] = found
    cmd_timeout = float(RUNNER_TIMEOUT_SECONDS)
    grace = float(RUNNER_GRACE_SECONDS)
    if wall_end is not None:
        if max_wall is not None and max_wall <= 0.0:
            return RUNNER_DOWN, []
        remaining = wall_end - time.monotonic()
        if remaining <= 0.0:
            return RUNNER_DOWN, []
        grace = min(grace, remaining / 4.0)
        headroom = min(0.1, remaining / 8.0)
        cmd_timeout = min(cmd_timeout, remaining - 2.0 * grace - headroom)
        if cmd_timeout <= 0.0:
            return RUNNER_DOWN, []
    try:
        code, stdout = _probe_exit(
            argv,
            env,
            capture_out=auto_probe or "--probe" in argv,
            timeout=cmd_timeout,
            grace=grace,
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return RUNNER_DOWN, []
    details = _parse_probe_backends(stdout) if stdout else []
    if code is None:
        return RUNNER_DOWN, details
    if code == 0:
        return RUNNER_OK, details
    return (RUNNER_BUSY if code == RUNNER_BUSY_EXIT else RUNNER_DOWN), details


def runner_status(env: Mapping[str, str], *, max_wall: float | None = None) -> str:
    """Ask the configured runner status command (read-only, no shell, bounded) and classify the answer: ok, busy
    (exit 75), down (any other exit, a command that cannot start, a timeout, or processes left running) or n/a (nothing
    configured: no error). When `max_wall` is given, both command timeout and SIGTERM/SIGKILL cleanup grace are
    bounded so the full call completes inside `max_wall`."""
    return probe_runner_detail(env, max_wall=max_wall)[0]


def latest_runner_job(env: Mapping[str, str]) -> str | None:
    """Read the most recent sanitized audit metadata (backend=, profile=, failover) from ra-remote logs."""
    xdg = env.get("XDG_STATE_HOME", "")
    home = env.get("HOME", "")
    if xdg and os.path.isabs(xdg):
        logs = Path(xdg) / "ra-remote" / "logs"
    elif home and os.path.isabs(home):
        logs = Path(home) / ".local" / "state" / "ra-remote" / "logs"
    else:
        return None
    if not trusted_dir(logs):
        return None
    newest_path: Path | None = None
    newest_mtime = -1.0
    try:
        for entry in os.scandir(logs):
            if not RUNNER_LOG_NAME.fullmatch(entry.name):
                continue
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
                continue
            if st.st_mtime > newest_mtime:
                newest_mtime = st.st_mtime
                newest_path = Path(entry.path)
    except OSError:
        return None
    if newest_path is None:
        return None
    try:
        fd = os.open(newest_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            raw = os.read(fd, RUNNER_LOG_MAX_BYTES)
        finally:
            os.close(fd)
    except OSError:
        return None
    backend = ""
    profile = ""
    for line in raw.decode("utf-8", "replace").splitlines():
        if line.startswith("backend="):
            val = line.removeprefix("backend=").strip()
            if re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}(?: forced)?", val):
                backend = val
        elif line.startswith("profile="):
            val = line.removeprefix("profile=").strip()
            if re.fullmatch(r"[a-z0-9]{1,16}", val):
                profile = val
    job_id = newest_path.stem
    parts = [f"job={job_id}"]
    if backend:
        parts.append(f"backend={backend}")
    if profile:
        parts.append(f"profile={profile}")
    return " ".join(parts)


def runner_message(runner: str, backends: Sequence[str] = ()) -> str:
    suffix = f" Backends: {', '.join(backends)}." if backends else ""
    if runner == RUNNER_OK:
        if suffix:
            return f"Runner: reachable.{suffix} Offload full suites with safo-suite / ra-remote."
        return "Runner: reachable."
    if runner == RUNNER_BUSY:
        return f"Runner: busy (exit 75), not unreachable: retry or wait; no notice and no approval needed.{suffix}"
    if runner == RUNNER_DOWN:
        return f"Runner: NOT SEEN (its status command failed or timed out).{suffix} " + NOT_SEEN_CHOICES
    return ""


def session_message(
    doc: AgentsFile | None,
    state: dict[str, Any] | None,
    runner: str = RUNNER_NA,
    runner_backends: Sequence[str] = (),
) -> str:
    """The one line the session starts with: whether the local LLM and the runner are there, and what the briefs must
    then say. A thing not seen is reported to the owner with four choices; a hook line never approves a workaround."""
    if doc is None:
        local = "Local LLM: not checked (agents.yaml could not be read); treat it as not seen. " + NOT_SEEN_CHOICES
    elif state is None:
        local = (
            "Local LLM: reachability UNKNOWN (the probe state was not updated because a newer timestamp is already "
            "recorded); treat it as not seen. " + NOT_SEEN_CHOICES
        )
    elif not state["reachable"]:
        local = (
            "Local LLM: UNREACHABLE from this session (off the network it lives on, or the server is down; "
            "usually Twingate needs the owner to authenticate). " + NOT_SEEN_CHOICES
        )
    else:
        local = (
            "Local LLM: REACHABLE. Keep private or sensitive material local only. Prefer llm-local for CI/log "
            "digests, triage, bulk summaries and repeated drafts. Use cloud directly for non-sensitive work "
            "when quality matters or the task is mechanical. Group and count in code. "
            "Every Agent brief must name a configured local step or give the configured not-applicable marker "
            "and reason."
        )
    extra = runner_message(runner, runner_backends)
    from safo import routing_health

    prefix = f"{local} {extra}" if extra else local
    try:
        _, routing = routing_health.current_routing_status()
    except Exception:
        routing = "ROUTING FAIL: the routing check itself failed to run"
    return f"{prefix} {routing}"


def session_output(message: str) -> str:
    return json.dumps({"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": message}})


def read_state(path: Path | None) -> dict[str, Any] | None:
    if path is not None and not trusted_dir(path.parent):
        return None  # a folder another user could have written holds no state we trust
    try:
        raw = bounded_read(path) if path else b""
        state = loads(raw)
    except (OSError, ValueError, UnicodeError):
        return None
    ok = isinstance(state, dict) and isinstance(state.get("reachable"), bool)
    return state if ok and finite_time(state.get("ts")) else None


def state_health(state: dict[str, Any] | None, max_age: int, now: float) -> str:
    if state is None or not finite_time(now):
        return "unknown"
    age = now - state["ts"]
    if age < 0:
        return "unknown"  # clock rollback/future state, never described as zero minutes old
    return "stale" if age > max_age else "healthy"  # the configured age, as given: no clamp


def local_reachable(state: dict[str, Any] | None, max_age: int, now: float) -> bool:
    return bool(state and state["reachable"] and state_health(state, max_age, now) == "healthy")


def state_key(session: str, doc: AgentsFile) -> str:
    # Fingerprint the parsed merged configuration, including overrides, never serialize it to disk.
    data = dataclasses.asdict(doc)
    data.pop("source", None)
    data["agents"] = sorted(data["agents"], key=lambda row: row["id"])
    data["shapes"] = sorted(data["shapes"], key=lambda row: row["name"])
    for agent in data["agents"]:
        agent["limits"] = sorted(agent["limits"])
        for endpoint in agent["endpoints"]:
            endpoint["loaded_num_ctx"] = sorted(endpoint["loaded_num_ctx"])
    raw = json.dumps(data, sort_keys=True, default=str)
    return hashlib.sha256((session + "\0" + raw).encode()).hexdigest()


def state_path(folder: Path, session: str, doc: AgentsFile) -> Path:
    return folder / ("probe-" + state_key(session, doc) + ".json")


def repo_path(path: Path) -> Path:
    return path.with_name(path.name + ".repo")


def touch(path: Path) -> None:
    """Mark a file as used now, so pruning by age never removes the state of a session that is still running."""
    with contextlib.suppress(OSError):
        os.utime(path)


def bind_repo(path: Path, repo: str | None, source: object) -> str:
    """Bind the session's repository, only at a fresh start. Returns bound, same, changed or unbound.

    A binding is created only when SessionStart says `source` is `startup`; the Claude Code hooks reference
    (https://code.claude.com/docs/en/hooks, SessionStart: `source` is one of startup, resume, clear, compact, fork)
    gives that field. For any other source, or none, an existing binding is found or the answer is `unbound`, which
    the caller treats as fail closed: a binding lost to pruning is never re-derived from the working tree, which an
    agent can rewrite. An existing binding is never replaced, and reading it refreshes its age.
    """
    target = repo_path(path)
    with file_lock(target.with_name(target.name + ".lock")):
        try:
            bound = loads(bounded_read(target))
        except FileNotFoundError:
            if source != "startup":
                return "unbound"
            write_text(target, json.dumps({"repo": repo}, sort_keys=True))
            return "bound"
        except (OSError, ValueError, UnicodeError):
            return "changed"  # an unreadable binding is treated as a change: it is never silently replaced
        if isinstance(bound, dict) and bound.get("repo") == repo:
            touch(target)
            return "same"
        return "changed"


def read_bound_repo(path: Path | None, refresh: bool = True) -> str | None:
    """The repository bound at SessionStart, or None (not bound, unreadable, untrusted folder): never exempt. With
    `refresh` the file's modification time is also refreshed; the guard passes False (its read runs in a bounded worker
    thread that may be left behind) and calls refresh_bound_repo itself, after its decision is delivered."""
    if path is None or not trusted_dir(path.parent):
        return None
    try:
        bound = loads(bounded_read(repo_path(path)))
    except (OSError, ValueError, UnicodeError):
        return None
    value = bound.get("repo") if isinstance(bound, dict) else None
    if refresh:
        touch(repo_path(path))  # the session is alive: keep its binding out of the age-based prune
    return value if isinstance(value, str) else None


def refresh_bound_repo(path: Path | None) -> None:
    """Keep a live session's binding out of the age-based prune (a utime). A health hint: best effort, never part of a
    verdict."""
    if path is not None and trusted_dir(path.parent):
        touch(repo_path(path))


def probe_state_updater(
    results: list[tuple[Endpoint, Probe]],
    when: float,
    *,
    failure_threshold: int = 1,
    max_state_age: int | None = None,
) -> Callable[[dict[str, Any] | None], dict[str, Any]]:
    """Build a locked state transition callback for `save_state`.

    Computes `probe_state` from the authoritative state read under the state file's lock so overlapping probes cannot
    lose failure counts. If a slightly newer overlapping failed probe already wrote after the same `last_seen`, the
    monotonic timestamp is preserved so this failure is still counted toward `failure_threshold` instead of dropped.
    """
    raw_reachable = any("general" in e.roles and p.reachable for e, p in results)

    def update(previous: dict[str, Any] | None) -> dict[str, Any]:
        effective_when = when
        if not raw_reachable and isinstance(previous, Mapping):
            prev_ts = previous.get("ts")
            prev_failures = _previous_failures(previous)
            prev_last_seen = _previous_last_seen(previous)
            if (
                prev_failures > 0
                and isinstance(prev_ts, int | float)
                and not isinstance(prev_ts, bool)
                and finite_time(prev_ts)
                and finite_time(when)
                and float(prev_ts) > when
                and (prev_last_seen is None or when >= prev_last_seen)
            ):
                effective_when = float(prev_ts)
        return probe_state(
            results,
            effective_when,
            previous=previous,
            failure_threshold=failure_threshold,
            max_state_age=max_state_age,
        )

    return update


def save_state(
    path: Path,
    state: dict[str, Any] | Callable[[dict[str, Any] | None], dict[str, Any]],
) -> bool:
    with file_lock(path.with_name(path.name + ".lock")):
        previous = read_state(path)
        resolved = state(previous) if callable(state) else state
        if previous and previous["ts"] > resolved["ts"]:
            return False
        try:
            write_text(path, json.dumps(resolved, sort_keys=True))
        except (OSError, ValueError):
            # Never leave a formerly reachable result active after a failed refresh.
            path.unlink(missing_ok=True)
            raise
    return True


STATE_FILE = re.compile(r"probe-[0-9a-f]{64}\.json(?:\.lock|\.attempt|\.attempt\.lock|\.notice|\.repo|\.repo\.lock)?")
STATE_KEEP_SECONDS = 7 * 86400  # a probe file nobody has touched for a week belongs to a session that is long over
PRUNE_SCAN_LIMIT = 2000  # entries looked at per call, so a folder full of files cannot make a session start slow


def prune_state(folder: Path, now: float) -> None:
    """Remove stale per-session probe files, only ones that are ours by name and regular files. Never raises."""
    try:
        with os.scandir(folder) as entries:
            for seen, entry in enumerate(entries):
                if seen >= PRUNE_SCAN_LIMIT:
                    break
                try:
                    ours = STATE_FILE.fullmatch(entry.name) and entry.is_file(follow_symlinks=False)
                    if ours and now - entry.stat(follow_symlinks=False).st_mtime > STATE_KEEP_SECONDS:
                        os.unlink(entry.path)
                except OSError:
                    continue
    except OSError:
        return


def attempt_path(path: Path) -> Path:
    return path.with_name(path.name + ".attempt")


def notice_path(path: Path) -> Path:
    return path.with_name(path.name + ".notice")


def claim_reprobe(path: Path, now: float) -> bool:
    """True when this call may re-probe: once per REPROBE_INTERVAL_SECONDS for a session and configuration, whether or
    not the previous attempt worked. The attempt is recorded before the probe runs, so a slow or failing endpoint is
    asked once a minute and not once per dispatch."""
    marker = attempt_path(path)
    with file_lock(marker.with_name(marker.name + ".lock")):
        try:
            recorded = loads(bounded_read(marker, 64))
        except (OSError, ValueError, UnicodeError):
            recorded = None
        last = recorded.get("ts") if isinstance(recorded, dict) else None
        if isinstance(last, (int, float)) and finite_time(last) and 0 <= now - last < REPROBE_INTERVAL_SECONDS:
            return False
        write_text(marker, json.dumps({"ts": now}))
    return True


def reprobe(
    doc: AgentsFile,
    path: Path,
    now: float,
    timeout: float = REPROBE_TIMEOUT_SECONDS,
) -> dict[str, Any] | None:
    """Refresh a state in place, bounded and rate limited. `timeout` is per request and the whole probe is cut off at
    twice that, so a server that answers a byte at a time cannot hold the hook. Never raises: None means the state
    could not be refreshed (rate limited, a probe or storage failure, or a newer result already stored), and the caller
    treats local reachability as unknown."""
    try:
        if not claim_reprobe(path, now):
            return None
        started = time.monotonic()
        results = probe_all(doc, lambda endpoint: probe(endpoint, timeout), wait=2 * timeout + REPROBE_SLACK_SECONDS)
        completed = now + time.monotonic() - started  # completion time, as at SessionStart
        updater = probe_state_updater(
            results,
            completed,
            failure_threshold=doc.hooks.probe_failure_threshold,
            max_state_age=doc.hooks.max_state_age_seconds,
        )
        written: dict[str, Any] | None = None

        def capture(previous: dict[str, Any] | None) -> dict[str, Any]:
            nonlocal written
            written = updater(previous)
            return written

        return written if save_state(path, capture) else None
    except Exception:
        return None


def notice_unclaimed(path: Path) -> bool:
    """READ-ONLY: True while the session's one probe notice has not been claimed (the flag does not exist). Safe to run
    in a worker that is left behind: it changes nothing."""
    return not os.path.lexists(notice_path(path))


def claim_notice(path: Path) -> bool:
    """Claim the notice (create the flag, O_EXCL): True once per session and configuration. Later dispatches in the same
    degraded state stay quiet; the decision log still records every one of them. When the flag cannot be made, say it:
    a repeated warning beats a hidden one. The guard calls this only AFTER the line carrying the notice was delivered,
    on its own thread."""
    marker = notice_path(path)
    try:
        ensure_dir(marker.parent)
        os.close(os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
    except FileExistsError:
        return False
    except OSError:
        return True
    return True


# -- the guard -------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Verdict:
    rules: tuple[str, ...]
    reasons: tuple[str, ...]
    model: str
    local_step: bool
    na: bool
    pace_class: str | None = None
    pace_mode: str | None = None
    pace_route: str | None = None
    pace_override: str | None = None
    pace_route_error: bool = False
    approval_method: str | None = None
    approval_signer: str | None = None
    downgrade_blocked: bool = False
    weaker_than_enrolled: bool = False
    policy_invalid: bool = False
    replay_refused: bool = False
    key_approval_blocking: bool = False
    gate_warn_deny: bool = False
    gate_block_deny: bool = False
    gate_evaluated: bool = False
    outage_exception: bool = False
    read_only_issue_exempt: bool = False

    @property
    def override_digest(self) -> str | None:
        if self.pace_override is None:
            return None
        return hashlib.sha256(self.pace_override.strip().lower().encode("utf-8")).hexdigest()[:12]

    @property
    def override_len(self) -> int | None:
        return len(self.pace_override) if self.pace_override is not None else None


FULL_MODEL_ID = re.compile(
    r"claude-([a-z]+)-[0-9]+(?:-[0-9]+)*(?:-(?:low|medium|high|xhigh))?"
)  # claude-opus-5-5 or claude-sonnet-5-5-medium: a full id of a named family
APPROVAL_NOTE = paceroute.APPROVAL_NOTE


def known_agents(doc: AgentsFile, model: str) -> list[Agent]:
    """Every agent a model value names: an exact (case-insensitive) agent model or id, or a full id of that model's
    family. Two agents may share a model, so all of them count. Anything else, `inherit` and a fork's missing model
    included, names none."""
    lowered = model.lower()
    family = FULL_MODEL_ID.fullmatch(lowered)
    wanted = {lowered, family.group(1)} if family else {lowered}
    return [a for a in doc.agents if a.model and (a.model.lower() in wanted or a.id.lower() in wanted)]


def _pace_mode() -> str:
    decision = pace.current_decision()
    return decision.mode if decision is not None else "unknown"


def _claude_dispatch(doc: AgentsFile, model: str, tool_input: Mapping[str, Any], client: str = "claude-code") -> bool:
    agents = known_agents(doc, model) if model else []
    if not agents and client == ANTIGRAVITY_CLIENT and antigravity_model(model):
        # A Gemini dispatch spends no Claude Code quota, so Claude pace-routing does not apply to it.
        return False
    return not agents or any(a.kind == "claude" or a.id.lower().startswith("claude-") for a in agents)


def needs_approval(doc: AgentsFile, model: str) -> bool:
    """True when `model` names an agent that agents.yaml marks approval_required (Opus, in the shipped file); with
    several agents on one model, any one of them is enough, so the order of agents.yaml never decides."""
    return any(a.approval_required for a in known_agents(doc, model))


APPROVAL_POLICY_PATH = Path("/etc/safo/approval-policy.json")


def approval_policy() -> tuple[str, frozenset[str]]:
    """Read the optional trusted policy; an invalid policy is represented by invalid."""
    path = Path(APPROVAL_POLICY_PATH)
    try:
        if not path.is_absolute():
            raise ValueError
        try:
            path.lstat()
        except FileNotFoundError:
            return "none", frozenset()
        if any(part.is_symlink() for part in (path, *path.parents)):
            raise ValueError
        raw = geminisign.read_trust_file(path, 0, "approval policy")
        data = loads(raw, geminisign.TRUST_FILE_BYTES)
        if (
            not isinstance(data, dict)
            or set(data) != {"version", "method_floor", "gated_models"}
            or type(data["version"]) is not int
            or data["version"] != 1
            or data["method_floor"] != "key"
            or not isinstance(data["gated_models"], list)
            or any(not isinstance(x, str) or not x.strip() for x in data["gated_models"])
        ):
            raise ValueError
        return "key", frozenset(x.strip().lower() for x in data["gated_models"])
    except geminisign.MissingTrustFile:
        return "none", frozenset()
    except (OSError, ValueError, UnicodeError, gemini.RefusedError):
        return "invalid", frozenset()


MODEL_SIGNERS = Path("/etc/safo/model-allowed-signers")
MODEL_REVOKED = Path("/etc/safo/model-revoked-signers")


def enrolled_key_count() -> int | None:
    """Count enrolled hardware keys, or return None when configured trust cannot be read."""
    if not os.path.lexists(MODEL_SIGNERS):
        return 0
    try:
        roster = geminisign.load_roster(
            geminisign.Trust(MODEL_SIGNERS, MODEL_REVOKED),
            enroll_namespace=geminisign.MODEL_APPROVAL_NAMESPACE,
        )
        return sum(key.hardware and not roster.is_revoked(key) for key in roster.keys)
    except (OSError, ValueError, gemini.RefusedError):
        return None


def effective_method(hooks: Hooks, roster_state: int | None) -> str:
    """Resolve an explicit method or select the enrollment-sensitive default."""
    return hooks.approval_method or ("key" if roster_state is None or roster_state > 0 else "token")


def _consume_key_approval(model: str, brief_digest: str, *, deadline: float | None = None) -> tuple[str | None, bool]:
    """Verify and consume an available approval, failing closed on errors."""
    try:
        base = os.environ.get("XDG_STATE_HOME", "")
        if not base or not Path(base).is_absolute():
            base = str(Path.home() / ".local" / "state")
        store = keyapproval.Store(
            Path(base) / "safo" / "model-approvals",
            MODEL_SIGNERS,
            MODEL_REVOKED,
        )
        approval = store.find_valid(
            model, brief_digest, dt.datetime.now(dt.UTC), **({"deadline": deadline} if deadline is not None else {})
        )
        if deadline is not None and time.monotonic() >= deadline:
            raise keyapproval.StoreUnavailable("approval store unavailable")
        if approval is not None and not store.consume(approval.id):
            raise keyapproval.StoreUnavailable("recording failed")
        return (approval.signer if approval is not None else None, store.last_replay_skipped)
    except keyapproval.StoreUnavailable:
        raise
    except Exception:
        return (None, False)


def is_clearly_ungated(model: object) -> bool:
    """Recognize only the supported ungated aliases and versioned model names."""
    if not isinstance(model, str) or not model.isascii():
        return False
    model = model.strip().lower()
    return (
        model in ("sonnet", "haiku")
        or re.fullmatch(r"claude-(sonnet|haiku)-[0-9]+(-[0-9]+)*(-[0-9]{8})?(-(low|medium|high|xhigh))?", model)
        is not None
    )


ANTIGRAVITY_CLIENT = "antigravity-cli"
ANTIGRAVITY_ALIASES = frozenset({"flash", "flash_lite", "pro"})
_GEMINI_V4_FAMILY = r"(?:neon|carbon|helium|hydrogen)"
_GEMINI_V4_EFFORT = r"(?:low|medium|high|xhigh)"
_GEMINI_ID = re.compile(
    r"gemini-[0-9]+(\.[0-9]+)*-(pro|flash|flash-lite)(-preview)?(-[0-9]{2}-[0-9]{2}|-[0-9]{3})?"
    rf"|gemini-[4]-{_GEMINI_V4_FAMILY}(?:-{_GEMINI_V4_EFFORT})?"
)
_GEMINI_NAME = re.compile(
    r"gemini [0-9]+(\.[0-9]+)* (pro|flash|flash lite)( \((low|medium|high)\))?"
    rf"|gemini (?:4 )?{_GEMINI_V4_FAMILY}(?: \({_GEMINI_V4_EFFORT}\))?"
)


def antigravity_model(model: object) -> bool:
    """True for an Antigravity Gemini alias, approved Gemini model id or display name. Anything else (Opus, cyber-tier
    names, arbitrary text, non-ASCII, non-strings) is False. Only the antigravity-cli client may call this."""
    if not isinstance(model, str) or not model.isascii():
        return False
    lowered = model.lower()
    return (
        lowered in ANTIGRAVITY_ALIASES
        or _GEMINI_ID.fullmatch(lowered) is not None
        or _GEMINI_NAME.fullmatch(lowered) is not None
    )


def _concrete_gemini_model(model: object) -> bool:
    """The adapter recognizes symbolic aliases, but the guard cannot verify their effective target."""
    return isinstance(model, str) and model.lower() not in ANTIGRAVITY_ALIASES and antigravity_model(model)


def potentially_gated(
    tool_input: Mapping[str, Any],
    doc: AgentsFile | None,
    policy: tuple[str, frozenset[str]],
    client: str = "claude-code",
) -> bool:
    """Conservatively classify dispatches whose effective model may require approval."""
    raw = tool_input.get("model")
    model = raw.strip().lower() if isinstance(raw, str) else ""
    if model in policy[1]:
        return True
    if client == ANTIGRAVITY_CLIENT and model == "inherit":
        # `inherit` is the lead's own model, which the hook cannot see: an empty policy cannot establish its identity.
        return True
    if client != ANTIGRAVITY_CLIENT and antigravity_model(raw):
        return True
    gemini = client == ANTIGRAVITY_CLIENT and _concrete_gemini_model(raw)
    if client == ANTIGRAVITY_CLIENT and not gemini and not is_clearly_ungated(raw):
        return True
    if doc is None:
        return not (is_clearly_ungated(model) or gemini)
    agents = known_agents(doc, model) if model else []
    if agents:
        return any(agent.approval_required or (gemini and agent.model.lower() != model) for agent in agents)
    return model not in ("sonnet", "haiku") and not gemini


def gate_outcome(potential: bool, method: str, policy_state: str, approval: str, mode: str) -> tuple[bool, str]:
    """Decide the approval gate independently of other dispatch rules."""
    if not potential:
        return False, ""
    if policy_state == "invalid":
        return True, "approval-unavailable"
    if approval == method:
        return False, ""
    if method == "key" or mode == "block":
        return True, "approval-required"
    return False, ""


def antigravity_model_denial(doc: AgentsFile, models: object, policy: tuple[str, frozenset[str]]) -> Verdict | None:
    """Switches and inner calls have no independent brief to authorize a gated model."""
    if policy[0] == "invalid":
        return Verdict(("approval-unavailable",), ("The approval policy is unavailable.",), "", False, False)
    if not isinstance(models, list) or not models:
        return Verdict(("approval-unavailable",), ("Missing Antigravity model list.",), "", False, False)
    for model in models:
        if not _concrete_gemini_model(model) or names_cyber_tier(model):
            return Verdict(("approval-required",), ("A concrete approved Gemini model is required.",), "", False, False)
        if potentially_gated({"model": model}, doc, policy, ANTIGRAVITY_CLIENT):
            return Verdict(
                ("approval-required",), ("Approval is required for this Antigravity model.",), "", False, False
            )
    return None


_LOCAL_REASON = re.compile(
    r"(?:code|implementation|security|architecture|spec(?:ification)?|copy|state-change|credentials|"
    r"exact-owner-text|tiny|mechanical|(?:a[ \t]+)?(?:one-line[ \t]+)?(?:rename|tiny edit)|"
    r"independent[ \t]+code[ \t]+review|unit test|test scripts|read-only local inspection)\b",
    re.ASCII,
)
_LOCAL_EXCUSE = re.compile(
    r"\b(?:(?:fast(?:er)?|quick(?:er)?|easy|easier)(?=[ \t]*(?:[.!?,;]*$|than[ \t]+(?:llm-local|local\b)))|"
    r"convenien\w*|cheap(?:er)?|skip\w*|bypass\w*|lazy|lazier|"
    r"prefer\w*|laziness|unsure|vague|whatever|maybe|might|unspecified|unknown|stuff|"
    r"don'?t[ \t]+want|do[ \t]+not[ \t]+want|ok(?:ay)?)\b",
    re.ASCII,
)
_LOCAL_NEGATION = re.compile(
    r"[ \t,:;()-]*(?:(?:is|was|has been|will be)[ \t]+)?"
    r"\b(?:not|no|never|skip|avoid|without|don'?t|do\s+not|cannot|can'?t|won'?t|"
    r"disabled|disable|off|offline|unavailable|down|unused|omitted|omit|bypassed|bypass|"
    r"ignored|ignore|declined|refused|failed|blocked|skipped)\b",
    re.IGNORECASE | re.ASCII,
)
_LOCAL_STEP_SKIP = re.compile(
    r"\b(?:skip(?:ping)?|bypass(?:ing)?|omit(?:ting)?|avoid(?:ing)?|"
    r"ignore|ignoring|never|don'?t|do[ \t]+not|cannot|can'?t|won'?t|"
    r"not[ \t]+(?:use|run|call|invoke|execute)|"
    r"without[ \t]+(?:running|using|calling|invoking|local|llm-local|safo|it|this|that)|"
    r"(?:send|go|route|dispatch)[ \t]+(?:it[ \t]+)?(?:directly|to[ \t]+(?:the[ \t]+)?cloud)|"
    r"direct[ \t]+to[ \t]+cloud)\b|"
    r"\binstead\b(?=[ \t]*(?:$|[,;:.)!?\]|]|&&|of[ \t]+(?:the[ \t]+)?(?:local|llm-local|safo)\b)|[ \t]+--?[ \t]+)|"
    r"(?:^|[;,:.\|(\[]|&&|\|\||[ \t]+--?[ \t]+|\b(?:and|or|but|then)\b)[ \t]*(?:(?:just|please)[ \t]+)?"
    r"(?:use|run)[ \t]+(?:(?:the|a)[ \t]+)?cloud\b"
    r"(?=[ \t]*(?:$|[,;:.)!?\]|]|&&|(?:instead|directly|only|models?|llms?|ai|agents?|to|for)\b)|[ \t]+--?[ \t]+)",
    re.IGNORECASE | re.ASCII,
)
_LOCAL_CLAUSE_SPLIT = re.compile(r"[;,.\|\(\)]|&&|\|\||[ \t]+--?[ \t]+")
_LOCAL_TARGET_NEGATION = re.compile(
    r"\b(?:llm-local|safo[ \t]+local[ \t]+run|local(?:[- \t]llm|[ \t]+model|[ \t]+step))\b"
    r"[^\r\n]{0,40}\b(?:disabled|disable|off|offline|unavailable|down|unused|omitted|omit|"
    r"bypassed|bypass|ignored|ignore|declined|refused|failed|blocked|skipped|skip|"
    r"not[ \t]+(?:used|run|needed|required))\b",
    re.IGNORECASE | re.ASCII,
)
_LOCAL_FILLER = re.compile(
    r"an|the|and|or|but|for|of|to|in|on|is|it|this|that|just|only|because|with|as|"
    r"some|so|no|not|yes|please|really|very|blah|foo|bar|things|etc|needed|required|necessary|"
    r"none|nothing|null|nil|empty|blank|tbd|todo|placeholder|misc|general|other|n/a|na"
)


def _local_reason(note: str) -> tuple[bool, bool]:
    """Return whether the reason qualifies and whether it explicitly requests direct cloud routing."""
    if _LOCAL_EXCUSE.search(note):
        return False, False
    category, separator, detail = note.partition(":")
    category = category.strip()
    # Only an explicit category and detail justify direct routing during a text outage.
    direct = bool(separator and (category == "quality" or _LOCAL_REASON.fullmatch(category)))
    if not direct and not _LOCAL_REASON.match(note):
        return False, False
    if re.match(r"\s*(?:no|not|without)\b", detail):
        return False, False
    content = detail if direct else note
    words = re.findall(r"\b[a-z]{2,}(?:-[a-z]+)*\b", content, re.ASCII)
    meaningful = {word for word in words if not _LOCAL_FILLER.fullmatch(word)}
    if direct:
        meaningful.difference_update(category.split())
    # "test" alone is filler, but "unit test" and "test scripts" are supported reasons.
    if meaningful == {"test"}:
        return False, False
    minimum = 2 if not direct or category == "quality" else 1
    if len(meaningful) < minimum:
        return False, False
    if category == "quality" and not re.search(
        r"\b(?:code|implementation|security|architecture|spec(?:ification)?s?|copy|review|design|"
        r"judgment|analysis|wording|typo|fix|correction|rename|edit|formatting|replacement|refactor|patch|diff)\b",
        detail,
        re.ASCII,
    ):
        return False, False
    # A specific edit can stand alone, unlike a generic verb such as "update".
    if (
        category in {"mechanical", "tiny"}
        and len(meaningful) == 1
        and meaningful.isdisjoint({"typo", "rename", "formatting", "whitespace", "indentation", "spelling"})
    ):
        return False, False
    return True, direct


def _step_negated(rest: str) -> bool:
    """Return True when any clause or instruction in a local-llm step line negates or skips the local step."""
    if _LOCAL_NEGATION.match(rest) or _LOCAL_STEP_SKIP.search(rest) or _LOCAL_TARGET_NEGATION.search(rest):
        return True
    return any(_LOCAL_NEGATION.match(clause) for clause in _LOCAL_CLAUSE_SPLIT.split(rest)[1:])


def _trusted_data_class(doc: AgentsFile, bound_repo: str | None, data_class: str | None) -> str:
    """Resolve trusted boundary classification; absence or unknown values fail closed to private."""
    if data_class is not None:
        if type(data_class) is not str:
            return "private"
        norm = data_class.strip().lower()
        return norm if norm in DATA_CLASSES else "private"
    if isinstance(bound_repo, str) and bound_repo.strip():
        return doc.repo_setting(bound_repo.strip()).data_class
    return "private"


def _has_private_content(prompt: str, terms: TermsSource, deadline: float | None) -> bool:
    """Defense-in-depth check for secret shapes or configured private terms in brief text."""
    if gemini.has_secret_shape(prompt):
        return True
    folded = gemini.fold(prompt)
    if folded != prompt and gemini.has_secret_shape(folded):
        return True
    loaded: tuple[re.Pattern[str], ...] = ()
    if callable(terms):
        try:
            loaded = tuple(terms())
        except Exception:
            return True
    elif terms:
        loaded = tuple(terms)
    if not loaded:
        return False
    limit = max(0.5, min(5.0, deadline - time.monotonic())) if deadline is not None else 5.0
    try:
        return gemini.private_term_hit(loaded, [prompt, folded], limit)
    except gemini.TermsCheckError:
        return True


def _antigravity_research_dispatch(client: str, tool_input: Mapping[str, Any]) -> bool:
    """Only invoke_subagent supplies a subtype through the trusted shim. Role and prose cannot select it.

    Waives missing issue/local-LLM lines only for Antigravity GUI `browser` subagents; `research`
    subagents remain governed by the explicit audited `issue: n/a - <reason>` marker rule (#1209).
    """
    prompt, model = tool_input.get("prompt"), tool_input.get("model")
    return (
        client == ANTIGRAVITY_CLIENT
        and tool_input.get("subagent_type") == "browser"
        and "extra_models" not in tool_input
        and isinstance(prompt, str)
        and bool(prompt.strip())
        and _concrete_gemini_model(model)
        and not names_cyber_tier(model)
    )


def _has_issue_marker(prompt: str) -> bool:
    normalized = unicodedata.normalize("NFKC", prompt)
    visible = "".join(
        ch for ch in normalized if ch in " \t\n\r\f\v" or unicodedata.category(ch) not in {"Mn", "Mc", "Me", "Cf", "Cc"}
    )
    return re.search(r"\bissue\s*:", visible, re.IGNORECASE) is not None


def check_dispatch(
    doc: AgentsFile,
    tool_input: Mapping[str, Any],
    reachable: bool,
    resolve: tracking.Resolver | None = None,
    repo: Callable[[], str | None] = lambda: None,
    approval_check: ApprovalCheck | None = None,
    terms: TermsSource = (),
    deadline: float | None = None,
    pace_mode_override: str | None = None,
    *,
    confirmed_outage: bool = False,
    client: str = "claude-code",
    data_class: str | None = None,
) -> Verdict:
    """Apply the routing rules to one Agent tool call.

    The guard supplies `resolve` to require an open tracking item. Trusted GUI research can omit the reference
    and the local step. Any supplied reference still goes through the normal tracking check.
    """
    raw_prompt, raw_model = tool_input.get("prompt"), tool_input.get("model")
    prompt = raw_prompt if isinstance(raw_prompt, str) else ""
    raw = raw_model.strip() if isinstance(raw_model, str) else ""
    # A model is explicit only when it names a known agent. `inherit`, garbage and a fork's missing model resolve to
    # the parent's model, which the hook cannot see, so they are treated as if they might be an approval-required one.
    agents = known_agents(doc, raw) if raw else []
    known = bool(agents)
    gui_research = _antigravity_research_dispatch(client, tool_input)
    if client == ANTIGRAVITY_CLIENT:
        # Only registered Sonnet and Haiku hosts can also use Claude routing.
        known = _concrete_gemini_model(raw_model) or (known and is_clearly_ungated(raw_model))
        # An approved Gemini spelling cannot cover a different configured target, even with a complete brief.
        if _concrete_gemini_model(raw_model) and any(
            a.model.lower() != raw.lower() or (gui_research and names_cyber_tier((a.id, a.limits))) for a in agents
        ):
            known = False
    elif antigravity_model(raw_model):
        # Only the antigravity-cli client may dispatch Antigravity/Gemini models.
        known = False
        agents = []
    if client == ANTIGRAVITY_CLIENT and not known:
        return Verdict(
            (UNKNOWN_MODEL, "approval-required"),
            ("Supply a concrete, approved Antigravity dispatch model.",),
            "unknown",
            False,
            False,
            gate_warn_deny=True,
            gate_block_deny=True,
            gate_evaluated=True,
        )
    unknown = (bool(raw) and not known) or (not raw and tool_input.get("subagent_type") in FORK_TYPES)
    model = raw.lower() if raw.lower() in ("sonnet", "haiku", "opus") else ("unknown" if raw or unknown else "")
    hooks = doc.hooks
    count = enrolled_key_count()
    method = effective_method(hooks, count)
    floor, policy_models = approval_policy()
    if client == ANTIGRAVITY_CLIENT and "extra_models" in tool_input:
        denial = antigravity_model_denial(doc, tool_input["extra_models"], (floor, policy_models))
        if denial is not None:
            return denial
    policy_state = "invalid" if floor == "invalid" else ("absent" if floor == "none" else "valid")
    potential = potentially_gated(tool_input, doc, (floor, policy_models), client)
    downgrade_blocked = floor == "key" and method == "token"
    if downgrade_blocked:
        method = "key"
    weaker_than_enrolled = method == "token" and count is not None and count > 0
    lowered = prompt.lower()
    # Match the original prompt with ASCII case folding. Unicode lowercasing can hide lookalikes.
    flags = re.ASCII | re.IGNORECASE | re.MULTILINE
    commands = "|".join(re.escape(command) for command in hooks.local_step_markers)
    marker = r"[ \t]+".join(re.escape(word) for word in hooks.na_marker.split())
    step_re = re.compile(rf"^[ \t]*local-llm:[ \t]*(?:{commands})(?=[ \t]|\r?$)([^\r\n]*)", flags)
    na_re = re.compile(r"^[ \t]*" + marker + r"([^\r\n]*)", flags)
    local_header_re = re.compile(r"^[ \t]*local-llm:([^\r\n]*)", flags)
    prompt_skip_re = re.compile(
        rf"(?:(?:do[ \t]+not|don'?t|never|skip|avoid|bypass|omit|ignore|without)[ \t]+"
        rf"(?:use[ \t]+|run[ \t]+|call[ \t]+|running[ \t]+|using[ \t]+)?(?:{commands})|"
        rf"(?:{commands})[ \t]+(?:(?:is|was|will be)[ \t]+)?"
        rf"(?:disabled|skipped|bypassed|off|offline|unavailable|blocked))\b",
        flags,
    )
    step_matches = list(step_re.finditer(prompt))
    negated_header = any(
        not na_re.match(header.group(0)) and step_re.match(header.group(0)) is None
        for header in local_header_re.finditer(prompt)
    )
    local_step = (
        bool(step_matches)
        and all(not _step_negated(step[1]) for step in step_matches)
        and not negated_header
        and prompt_skip_re.search(prompt) is None
    )
    notes = na_re.findall(prompt)
    note = notes[0].strip(" \t") if len(notes) == 1 else ""
    na, direct = _local_reason(note.lower()) if note.partition(":")[0].isascii() else (False, False)
    bound_repo = repo()
    trusted_class = _trusted_data_class(doc, bound_repo, data_class)
    prompt_local_only = (
        re.search(
            r"(?im)^[ \t]*(?:data[-_ ]class|sensitivity|classification)[ \t]*:[ \t]*(?:private|sensitive)\b",
            prompt,
        )
        is not None
    )
    local_only = (
        trusted_class not in CLOUD_DATA_CLASSES or prompt_local_only or _has_private_content(prompt, terms, deadline)
    )
    rules: list[str] = []
    reasons: list[str] = []
    # A hand-typed token can approve a resolved agent, but it cannot establish model identity.
    token = bool(agents) and method == "token" and policy_state != "invalid" and hooks.approval_token.lower() in lowered
    if not raw and not unknown:
        rules.append(NO_MODEL)
        reasons.append("no explicit `model` (name a known agent or model from agents.yaml)")
    if unknown:
        rules.append(UNKNOWN_MODEL)
        reasons.append(
            "unknown-model: the model is not a known agent. A model-less fork runs on the lead's model, which the "
            "guard cannot see; a placeholder or an unrecognised model name is refused the same way. Set model to "
            "sonnet or haiku in the Agent call (or a known agent from agents.yaml). A token cannot authorize an "
            "unknown model or a fork with no model, and the approval token from agents.yaml (hooks.approval_token) "
            f"is not proof of approval; {APPROVAL_NOTE}"
        )
    if method == "token" and any(a.approval_required for a in agents) and not token:
        rules.append(APPROVAL)
        reasons.append(
            f"model {model} needs the maintainer's recorded OK: add the approval token from agents.yaml "
            f"(hooks.approval_token) to the brief, with his reason, only once he has said yes; {APPROVAL_NOTE}"
        )
    approval_method = None
    approval_signer = None
    replay_refused = False
    store_unavailable = False
    recording_failed = False
    task_class = paceroute.parse_class(prompt)
    text_class = task_class in {"text-local", "public-copy", "web-read", "design-judgment"}
    outage_exception = False
    if local_only:
        # Agent and wrapper dispatches go to external workers, even when the brief names a local step.
        rules.append(LOCAL_ONLY)
        reasons.append(
            "private, sensitive, or unclassified material must stay local. "
            "Run llm-local directly, or supply a trusted public/internal classification."
        )
    elif confirmed_outage and not reachable and text_class and not direct:
        match = re.search(
            r"(?aim)^[ \t]*local-llm:[ \t]*n/a[ \t]*-[ \t]*outage[ \t]+"
            r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2}))[ \t]*$",
            prompt,
        )
        if match and len(notes) == 1:
            with contextlib.suppress(ValueError):
                outage_exception = dt.datetime.fromisoformat(match.group(1).upper()).tzinfo is not None
    if outage_exception:
        na = True
    if reachable:
        missing_local = not na and (bool(notes) or not local_step)
    elif confirmed_outage:
        missing_local = not (direct or outage_exception) if text_class else not na
    else:
        missing_local = False
    if missing_local and not gui_research:
        rules.append(NO_LOCAL_STEP)
        reasons.append(
            "the brief names no local step or lacks a valid reason for skipping it. "
            "Give one specific reason, such as quality: user-facing copy or mechanical: one-line correction. "
            "An outage exception requires a confirmed outage and timestamp."
        )
    read_only_issue_exempt = False
    # A supplied marker anywhere in a research brief must reach the strict tracking parser.
    if resolve is not None and (
        _has_issue_marker(prompt)
        if gui_research
        else not tracking.exempt(bound_repo if hooks.tracking_exempt_repos else None, hooks.tracking_exempt_repos)
    ):
        # Which repositories a brief may cite is operator configuration alone: nothing derived from the session counts.
        # Read-only exemption is gated strictly on the trusted tool-call envelope's subagent_type (exact-case
        # client-scoped built-in allowlist, never prompt text; config may only narrow it) and never applies to
        # multi-agent workflow scripts (extra_models) or unknown clients.
        builtin_ro = tracking.default_read_only_types(client)
        ro_types: tuple[str, ...] = (
            builtin_ro
            if hooks.read_only_subagent_types is None
            else tuple(kind for kind in hooks.read_only_subagent_types if kind in builtin_ro)
        )
        subagent = None if "extra_models" in tool_input else tool_input.get("subagent_type")
        if tracking.read_only_exempt(prompt, subagent, ro_types, hooks.read_only_issue_marker):
            read_only_issue_exempt = True
        else:
            broken = tracking.check(
                prompt,
                resolve,
                set(hooks.tracking_repos),
                subagent_type=subagent,
                read_only_types=ro_types,
                read_only_marker=hooks.read_only_issue_marker,
            )
            if broken:
                rules.append(broken[0])
                reasons.append("no hidden work: " + broken[1])
    for rule, why in research_findings(hooks, prompt, tool_input.get("subagent_type")):
        rules.append(rule)
        reasons.append(why)
    pace_class = None
    pace_mode = None
    pace_route = None
    pace_override = None
    pace_route_error = False
    try:
        pace_mode = _pace_mode() if pace_mode_override is None else pace_mode_override
        claude = _claude_dispatch(doc, raw, tool_input, client)
        raw_type = tool_input.get("subagent_type")
        # A missing or non-text type is the Agent tool's default, general-purpose: the hook always cross-checks.
        subagent_type = raw_type.strip() if isinstance(raw_type, str) and raw_type.strip() else "general-purpose"
        if not subagent_type.isascii() or any(not (char.isalnum() or char in "-_:.") for char in subagent_type):
            subagent_type = "unlisted"
        else:
            subagent_type = subagent_type.lower()
        operator_types = frozenset(kind.lower() for kind in hooks.research.search_types)
        for rule, why in paceroute.route_findings(prompt, claude, pace_mode, token, subagent_type, operator_types):
            rules.append(rule)
            reasons.append(why)
        pace_class = paceroute.parse_class(prompt)
        if pace_class is not None:
            pace_route = pace.route(pace_class, pace_mode)
            if claude and token:
                allowed = paceroute.ALLOWED_CLASSES_BY_TYPE.get(
                    subagent_type or "", paceroute.ALLOWED_CLASSES_BY_TYPE["general-purpose"]
                )
                if (
                    pace_route != "C"
                    or subagent_type not in paceroute.ALLOWED_CLASSES_BY_TYPE
                    or pace_class not in allowed
                ):
                    pace_override = paceroute.parse_override(prompt)
    except Exception:
        pace_route_error = True
        rules.append(paceroute.PACE_ROUTE)
        reasons.append("pace-route: the routing check failed, so the brief is blocked")
    try:
        # #1059: an Agent prompt is prose, never run; the surface-less shell-line rule is for commands only
        gemini_findings = findings(prompt, approval_check, terms, deadline, prose=True)
    except Exception:  # a check that cannot finish blocks: it never allows
        gemini_findings = [
            (GEMINI_PAID, "the Gemini check failed, so the brief is blocked"),
            (GEMINI_MATERIAL, "the Gemini check failed, so the brief is blocked"),
        ]
    for rule, why in gemini_findings:
        rules.append(rule)
        reasons.append(f"{rule}: {why}")
    gated = any(a.approval_required for a in agents) or raw.lower() in policy_models
    if gated and method == "key" and policy_state != "invalid":
        brief_digest = keyapproval.digest(raw.lower(), prompt)
        signer = None
        if not rules and method == "key":
            try:
                result = (
                    _consume_key_approval(raw.lower(), brief_digest, deadline=deadline)
                    if deadline is not None
                    else _consume_key_approval(raw.lower(), brief_digest)
                )
                if isinstance(result, tuple):
                    signer, replay_refused = result
                else:
                    signer = result
            except keyapproval.StoreUnavailable as exc:
                recording_failed = str(exc) == "recording failed"
                store_unavailable = not recording_failed
        if signer:
            approval_method = "key"
            approval_signer = signer if isinstance(signer, str) else None
        elif not rules and method == "token" and token:
            approval_method = "token"
        elif not token or method == "key":
            rules.insert(0, APPROVAL)
            message = (
                f"model {model} needs the maintainer's recorded OK: add the approval token from agents.yaml "
                f"(hooks.approval_token) to the brief only once he has said yes; {APPROVAL_NOTE}"
            )
            if method == "key":
                message = "Approval is required."
            if store_unavailable:
                message = "the approval store is unavailable"
            if recording_failed:
                message = "the approval could not be recorded"
            if method == "key" and len(rules) == 1 and not store_unavailable and not recording_failed:
                try:
                    base = os.environ.get("XDG_STATE_HOME", "")
                    if not base or not Path(base).is_absolute():
                        base = str(Path.home() / ".local" / "state")
                    store = keyapproval.Store(
                        Path(base) / "safo" / "model-approvals",
                        MODEL_SIGNERS,
                        MODEL_REVOKED,
                    )
                    challenge = store.challenge(raw.lower(), prompt, dt.datetime.now(dt.UTC))
                    message += (
                        f" Challenge {challenge.id}: run safo approve CHALLENGE_ID in a real terminal window; "
                        "the assistant session interactive ! command has no terminal for PIN and touch. "
                        "Set the key with --key, SAFO_APPROVAL_KEY, or hooks.approval_key_file. "
                        f"A challenge lasts {keyapproval.CHALLENGE_LIFE_MINUTES} minutes."
                    )
                except Exception:
                    message += " Approval state is unavailable."
            reasons.append(message)
    if potential and method == "token" and token:
        approval_method = "token"
    warn_deny, warn_reason = gate_outcome(potential, method, policy_state, approval_method or "none", "warn")
    block_deny, _block_reason = gate_outcome(potential, method, policy_state, approval_method or "none", "block")
    if warn_reason == "approval-unavailable":
        rules.append("approval-unavailable")
        reasons.append("approval policy is unavailable or invalid; approval is required")
    elif method == "key" and warn_reason == "approval-required":
        rules.append("approval-required")
        if APPROVAL not in rules:
            reasons.append("a model that may be gated needs an explicit model and a key approval")
    if (
        block_deny
        and method == "token"
        and policy_state != "invalid"
        and not any(rule in (NO_MODEL, UNKNOWN_MODEL, APPROVAL) for rule in rules)
    ):
        rules.append(APPROVAL)
        reasons.append("a model that may be gated needs approval")
    return Verdict(
        tuple(rules),
        tuple(reasons),
        model,
        local_step,
        na,
        pace_class,
        pace_mode,
        pace_route,
        pace_override,
        pace_route_error,
        approval_method,
        approval_signer,
        downgrade_blocked,
        weaker_than_enrolled,
        warn_reason == "approval-unavailable",
        replay_refused,
        method == "key" and warn_reason == "approval-required",
        warn_deny,
        block_deny,
        True,
        outage_exception,
        read_only_issue_exempt,
    )


def _phrase_in(phrase: str, lowered: str) -> bool:
    """True when `phrase` (or its plural) is in `lowered`, on word boundaries (`look upstream` is not `look up`)."""
    phrase = phrase.strip()
    if not phrase:
        return False

    def plural(word: str) -> str:
        if word.endswith("y"):
            return word[:-1] + "ies"
        return word + ("es" if word.endswith(("ch", "sh")) else "s")

    words = phrase.rsplit(maxsplit=1)
    last_plural = plural(words[-1])
    if len(words) == 2:
        last_plural = words[0] + " " + last_plural
    alternatives = {phrase, plural(phrase), last_plural}
    pattern = "|".join(re.escape(item) for item in alternatives)
    return re.search(r"(?<!\w)(?:" + pattern + r")(?!\w)", lowered) is not None


def research_findings(hooks: Hooks, prompt: str, subagent_type: object) -> list[tuple[str, str]]:
    """(rule, why) for the research rules. Warn only; unknown types fail open with a visible warning."""
    cfg = hooks.research
    lowered = prompt.lower()
    if not (cfg.route or cfg.ladder) or not any(_phrase_in(k, lowered) for k in cfg.intent_keywords):
        return []
    if re.search(r"\s+".join(re.escape(w) for w in cfg.na_marker.split()) + r"[ \t]*\S", lowered):
        return []  # a reason must follow on the same line
    out: list[tuple[str, str]] = []
    kind = subagent_type.strip() if isinstance(subagent_type, str) and subagent_type.strip() else "general-purpose"
    if cfg.route and kind.lower() not in cfg.search_types:
        if kind.lower() in NO_SEARCH_TYPES:
            why = f"subagent type {kind} has no search tool"
        else:
            why = f"unknown subagent type {kind} (not in hooks.research.search_types, so it may not be able to search)"
        out.append(
            (
                RESEARCH_ROUTE,
                f"research-route: this brief asks for a fact about a vendor, product, standard or document, and {why}. "
                f"Route the research to a type that can search ({', '.join(cfg.search_types)}), "
                "or write `research: n/a - <why>`",
            )
        )
    if cfg.ladder and RESEARCH_LINE.search(prompt) is None:
        out.append((RESEARCH_LADDER, LADDER_TEXT))
    return out


def decide(verdict: Verdict, mode: str) -> str:
    """allow when nothing is wrong; otherwise deny in block mode and warn (allow, but say so) in warn mode."""
    rules = verdict.rules
    if not rules:
        return "allow"
    if any(rule in ALWAYS_BLOCK for rule in rules):
        return "deny"
    if all(rule in WARN_ONLY for rule in rules):
        return "warn"
    return "deny" if mode == "block" else "warn"


def guard_output(decision: str, verdict: Verdict, hint: str = "Fix the brief next time.") -> str:
    """The JSON the hook prints, or nothing for a clean dispatch."""
    if decision == "allow":
        return ""
    reason = "safo hooks guard: " + "; ".join(verdict.reasons)
    if decision == "deny":
        return json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason,
                }
            }
        )
    return json.dumps(
        {
            "systemMessage": f"{reason} (warn mode: allowed)",
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "additionalContext": f"{reason}. {hint}",
            },
        }
    )


def log_record(
    when: str,
    decision: str,
    mode: str,
    verdict: Verdict | None,
    reachable: bool,
    health: str = "healthy",
    diagnostic: str = "",
    check_ms: int | None = None,
) -> dict[str, Any]:
    """One log line. No brief, no description: only the verdict and the model name. `check_ms` (#615) is the duration of
    a shell check that did not finish, in whole milliseconds; the key is absent from every other row."""
    record: dict[str, Any] = {
        "ts": when,
        "decision": decision,
        "mode": mode,
        "model": (verdict.model or None) if verdict else None,
        "local_reachable": reachable,
        "local_step": verdict.local_step if verdict else False,
        "na": verdict.na if verdict else False,
        "rules": list(verdict.rules) if verdict else [],
        "health": health,
        "diagnostic": diagnostic,
    }
    if verdict:
        if verdict.outage_exception:
            record["outage_exception"] = True
        if verdict.read_only_issue_exempt:
            record["read_only_issue_exempt"] = True
        if verdict.replay_refused:
            record["replay_refused"] = True
        if verdict.downgrade_blocked:
            record["downgrade_blocked"] = True
        if verdict.weaker_than_enrolled:
            record["weaker_than_enrolled"] = True
        if verdict.approval_method is not None:
            record["method"] = verdict.approval_method
        if verdict.approval_signer is not None:
            record["signer"] = verdict.approval_signer
        if verdict.pace_class in pace._ROUTES or may_use_cyber_tier(verdict.pace_class):
            record["class"] = verdict.pace_class
        if verdict.pace_mode in pace.MODES:
            record["pace_mode"] = verdict.pace_mode
        if verdict.pace_route in ("L", "X", "D", "C", "S"):
            record["route"] = verdict.pace_route
        if verdict.pace_override is not None:
            record["override"] = True
            record["override_digest"] = verdict.override_digest
            record["override_len"] = verdict.override_len
        if verdict.pace_route_error:
            record["diagnostic"] = "pace_route_error"
    if check_ms is not None:
        record["check_ms"] = check_ms
    return record


CORRUPT_KEEP = 5  # corrupt logs kept beside the log; the oldest beyond this are deleted


def quarantine_log(path: Path) -> None:
    """Move a log that is not valid UTF-8 to `<log>.corrupt-<UTC timestamp>-<pid>` (0600, same folder). It never touches
    `<log>.1`, the real archive. At most CORRUPT_KEEP such files are kept; the oldest names go first."""
    stamp = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%S")
    target = path.with_name(f"{path.name}.corrupt-{stamp}-{os.getpid()}")
    number = 0
    while os.path.lexists(target):  # the same second and process: never replace an earlier one
        number += 1
        target = path.with_name(f"{path.name}.corrupt-{stamp}-{os.getpid()}.{number}")
    os.rename(path, target)
    target.chmod(0o600)
    kept = sorted(p for p in path.parent.glob(path.name + ".corrupt-*") if p.is_file() and not p.is_symlink())
    for extra in kept[: max(0, len(kept) - CORRUPT_KEEP)]:
        with contextlib.suppress(OSError):
            extra.unlink()


def append_log(
    path: Path, record: dict[str, Any], limit: int = LOG_LIMIT_BYTES, lock_timeout: float = APPEND_LOCK_TIMEOUT
) -> None:
    raw = (json.dumps(record, sort_keys=True) + "\n").encode()
    if not valid_record(record) or len(raw) > RECORD_CAP or len(raw) > limit:
        raise ValueError("invalid or oversized record")
    with file_lock(path.with_name(path.name + ".lock"), timeout=lock_timeout):
        try:
            old = bounded_read(path, FILE_CAP)
        except FileNotFoundError:
            old = b""
        # Retained bytes that are not valid UTF-8, anywhere (a complete line or the incomplete tail), are corruption:
        # keep them under a new name, never over the archive, and start a fresh log.
        try:
            old.decode("utf-8")
        except UnicodeDecodeError:
            quarantine_log(path)
            old = b""
        # Recover only the incomplete tail; preserve complete retained records.
        complete = old[: old.rfind(b"\n") + 1]
        if complete != old:
            write_text(path, complete.decode("utf-8"))
        if len(complete) + len(raw) > limit:
            archive = path.with_name(path.name + ".1")
            os.replace(path, archive)  # one private archive; oldest retained history is deliberately discarded
            archive.chmod(0o600)
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb", buffering=0) as handle:
            os.fchmod(handle.fileno(), 0o600)
            if handle.write(raw) != len(raw):
                raise OSError("short log write")
            os.fsync(handle.fileno())


# -- install ---------------------------------------------------------------------------------------

COMMAND = re.compile(r"[A-Za-z0-9_./-]+(?: [A-Za-z0-9_./-]+)*")


def is_safo_path(word: str) -> bool:
    """An absolute, normalized path whose last component is safo (a venv or pipx install). Existence is checked at
    install time, where the operator can be told; ownership of an already installed hook needs only the shape."""
    return os.path.isabs(word) and os.path.normpath(word) == word and os.path.basename(word) == "safo"


def is_safo_guard_path(word: str) -> bool:
    """An absolute, normalized path whose last component is safo-guard (the script beside a venv's or pipx's safo)."""
    return os.path.isabs(word) and os.path.normpath(word) == word and os.path.basename(word) == "safo-guard"


def hook_entry(command: str, timeout: int, message: str = "") -> dict[str, Any]:
    entry: dict[str, Any] = {"type": "command", "command": command, "timeout": timeout}
    if message:
        entry["statusMessage"] = message
    return entry


def _tail_ok(tail: Sequence[str]) -> bool:
    if len(tail) % 2 or any(tail[i] not in ("--agents", "--agents-local") for i in range(0, len(tail), 2)):
        return False
    flags = tail[::2]
    return len(set(flags)) == len(flags) and all(Path(v).is_absolute() for v in tail[1::2])


# The guarded form a dotfiles repo uses so a machine without safo is not blocked:
#   command -v safo-guard >/dev/null 2>&1 && exec safo-guard || exit 0
# It runs exactly the command it wraps, so it is recognised as that command (status, install). Only this exact shape,
# and only when the program probed is the program exec'd, is unwrapped; anything else stays a foreign command.
_GUARDED = re.compile(r"command -v (?P<probe>\S+) >/dev/null 2>&1 && exec (?P<run>\S.*?) \|\| exit 0")


def unwrap_guarded(command: str) -> str | None:
    """The command inside the `command -v X >/dev/null 2>&1 && exec X ... || exit 0` wrapper, else None."""
    found = _GUARDED.fullmatch(command)
    if found is None:
        return None
    run = found.group("run")
    return run if COMMAND.fullmatch(run) and run.split(" ", 1)[0] == found.group("probe") else None


def _replace_guarded_run(command: str, run: str) -> str:
    """Replace the command inside a wrapper already accepted by unwrap_guarded()."""
    found = _GUARDED.fullmatch(command)
    if found is None:
        raise ValueError("not a guarded command")
    start, end = found.span("run")
    return f"{command[:start]}{run}{command[end:]}"


def command_signature(command: str, subcommand: str) -> tuple[str, ...] | None:
    try:
        words = shlex.split(command)
    except ValueError:
        return None
    # Only these explicit launch forms are owned: safo, python3 -m safo, or one absolute safo path. A changed
    # launcher needs manual migration.
    launches: tuple[tuple[str, ...], ...] = (("safo",), ("python3", "-m", "safo"))
    if words and is_safo_path(words[0]):
        launches = (*launches, (words[0],))
    for launch in launches:
        prefix = (*launch, "hooks", subcommand)
        if tuple(words[: len(prefix)]) != prefix:
            continue
        return launch if _tail_ok(words[len(prefix) :]) else None
    return None


def merge_hint_signature(command: str) -> tuple[str, ...] | None:
    """Recognize exact merge hint launchers while retaining their identity for installation."""
    if command in ("safo-merge-hint", "python3 -m safo.merge_hint"):
        return (command,)
    path = Path(command)
    if path.is_absolute() and path.name == "safo-merge-hint" and COMMAND.fullmatch(command):
        return (command,)
    return None


def guard_direct_signature(command: str) -> tuple[str, ...] | None:
    """The launcher of a command in the guard's own form (`safo-guard`, `python3 -m safo.guard`, or the absolute path
    of a safo-guard script) named by the safo launcher it corresponds to, so it compares with a legacy line's. A
    command is taken as written: the guarded wrapper is unwrapped by its callers (guard_form, _ensure), so the
    signature is never the answer for the wrapper itself."""
    try:
        words = shlex.split(command)
    except ValueError:
        return None
    candidates: tuple[tuple[tuple[str, ...], tuple[str, ...]], ...] = (
        (("safo-guard",), ("safo",)),
        (("python3", "-m", "safo.guard"), ("python3", "-m", "safo")),
    )
    if words and is_safo_guard_path(words[0]):
        candidates = (*candidates, ((words[0],), (words[0][: -len("-guard")],)))
    for prefix, launch in candidates:
        if tuple(words[: len(prefix)]) == prefix:
            return launch if _tail_ok(words[len(prefix) :]) else None
    return None


def guard_signature(command: str) -> tuple[str, ...] | None:
    """The launcher of an owned guard command, in either form (the legacy `... hooks guard` or the direct one)."""
    return command_signature(command, "guard") or guard_direct_signature(command)


def guard_form(command: str) -> str | None:
    """`new` for the direct entry point, `legacy` for `... hooks guard ...`, None for a command that is not ours. The
    guarded wrapper (`command -v X >/dev/null 2>&1 && exec X ... || exit 0`, only that exact shape, see unwrap_guarded)
    is read as the command it runs (#397, #615): status recognises it, install keeps it, and neither writes it."""
    plain = unwrap_guarded(command) or command
    if guard_direct_signature(plain) is not None:
        return "new"
    return "legacy" if command_signature(plain, "guard") is not None else None


def guard_timeout_report(settings: Any, env: Mapping[str, str]) -> tuple[bool, str]:
    """(matches, text): whether the installed guard hook's `timeout` and SAFO_GUARD_TIMEOUT (from the settings `env`
    block or this process) both equal GUARD_TIMEOUT_SECONDS, and what to tell the owner. Read only."""
    timeouts: list[Any] = []
    hooks = settings.get("hooks") if isinstance(settings, dict) else None
    groups = hooks.get("PreToolUse") if isinstance(hooks, dict) else None
    for group in groups if isinstance(groups, list) else []:
        inner = group.get("hooks") if isinstance(group, dict) else None
        for entry in inner if isinstance(inner, list) else []:
            command = entry.get("command") if isinstance(entry, dict) else None
            if isinstance(command, str) and guard_form(command):
                timeouts.append(entry.get("timeout"))
    block = settings.get("env") if isinstance(settings, dict) else None
    from_env = env.get(GUARD_TIMEOUT_ENV)
    declared: dict[str, str] = {GUARD_TIMEOUT_ENV: from_env} if from_env else {}
    if isinstance(block, dict) and isinstance(block.get(GUARD_TIMEOUT_ENV), str):
        declared = {GUARD_TIMEOUT_ENV: block[GUARD_TIMEOUT_ENV]}
    seen_env = installed_guard_timeout(declared) if declared else None
    hook_ok = bool(timeouts) and all(t == GUARD_TIMEOUT_SECONDS for t in timeouts)
    env_ok = seen_env == GUARD_TIMEOUT_SECONDS
    if hook_ok and env_ok:
        return True, f"ok ({GUARD_TIMEOUT_SECONDS} s, hook timeout and {GUARD_TIMEOUT_ENV} agree)"
    shown = ", ".join(str(t) for t in timeouts) if timeouts else "no guard entry"
    return False, (
        f"MISMATCH: hook timeout {shown}, {GUARD_TIMEOUT_ENV} {seen_env if seen_env is not None else 'unset'}; "
        f"expected {GUARD_TIMEOUT_SECONDS} for both; until then the guard plans for {OLD_GUARD_TIMEOUT_SECONDS} s "
        f'and refuses key-touch exemptions (set "timeout": {GUARD_TIMEOUT_SECONDS} on the guard hook and '
        f'"env": {{"{GUARD_TIMEOUT_ENV}": "{GUARD_TIMEOUT_SECONDS}"}} in settings.json)'
    )


def entry_problems(group: dict[str, Any], entry: Any, matcher: str, legacy_matchers: tuple[str, ...]) -> list[str]:
    """Why an entry that is ours (its command is recognised) would not run as the hook install writes, else []. The ONE
    rule: install refuses on any problem (it will not guess), and `status` reports the same problems, so the two cannot
    drift. The matcher must be the one install writes or one it still migrates; the type must be `command`."""
    problems = []
    if group.get("matcher", "") not in (matcher, *legacy_matchers):
        problems.append("wrong matcher")
    if not isinstance(entry, dict) or entry.get("type") != "command":
        problems.append("wrong type")
    return problems


def guard_forms(settings: Any) -> tuple[set[str], list[str]]:
    """The forms of the guard command a settings document holds under PreToolUse that WOULD RUN (install's acceptance
    rule, entry_problems), and the problems of the guard-shaped entries that would not (both empty: no guard)."""
    found: set[str] = set()
    problems: list[str] = []
    hooks = settings.get("hooks") if isinstance(settings, dict) else None
    groups = hooks.get("PreToolUse") if isinstance(hooks, dict) else None
    for group in groups if isinstance(groups, list) else []:
        inner = group.get("hooks") if isinstance(group, dict) else None
        for entry in inner if isinstance(inner, list) else []:
            command = entry.get("command") if isinstance(entry, dict) else None
            form = guard_form(command) if isinstance(command, str) else None
            if not form:
                continue
            issues = entry_problems(group, entry, GUARD_MATCHER, LEGACY_GUARD_MATCHERS)
            if issues:
                problems.extend(p for p in issues if p not in problems)
            else:
                found.add(form)
    return found, problems


def _ensure(
    hooks: dict[str, Any],
    event: str,
    matcher: str,
    entry: dict[str, Any],
    subcommand: str,
    legacy_matchers: tuple[str, ...] = (),
    signature: Callable[[str], tuple[str, ...] | None] | None = None,
) -> bool:
    groups = hooks.setdefault(event, [])
    if not isinstance(groups, list) or not all(isinstance(g, dict) for g in groups):
        raise ConfigError("settings: invalid hook groups; fix by hand")
    sign = signature or (lambda text: command_signature(text, subcommand))
    expected = sign(entry["command"])
    kept_entry: dict[str, Any] | None = None
    kept: list[dict[str, Any]] = []
    slot: int | None = None  # where our hook already sits: it is put back there, so a rerun reorders nothing
    for group in groups:
        inner = group.get("hooks", [])
        if not isinstance(inner, list):
            raise ConfigError("settings: invalid hooks list; fix by hand")
        remaining = []
        for existing in inner:
            command = existing.get("command") if isinstance(existing, dict) else None
            sig = sign(unwrap_guarded(command) or command) if isinstance(command, str) else None
            exact = command == entry["command"]
            if sig is not None or exact:
                if entry_problems(group, existing, matcher, legacy_matchers):
                    raise ConfigError("settings: ambiguous SAFO hook event/matcher/type; fix by hand")
                if sig != expected:
                    raise ConfigError("settings: changed invocation; migrate by hand")
                if isinstance(command, str) and (wrapped := unwrap_guarded(command)) is not None and kept_entry is None:
                    # Only the arguments of the SAME program are rewritten. A wrapper around another form (the legacy
                    # `safo hooks guard`, say) is kept exactly as found: replacing its run would leave a probe of one
                    # program and a run of another, which is no longer a wrapper we recognise.
                    same = wrapped.split(" ", 1)[0] == entry["command"].split(" ", 1)[0]
                    kept_entry = (
                        existing
                        if wrapped == entry["command"] or not same
                        else {**existing, "command": _replace_guarded_run(command, entry["command"])}
                    )
                # Normalize all owned fields and collapse duplicates, leaving siblings untouched.
                if slot is None:
                    slot = len(kept)
            else:
                remaining.append(existing)
        if remaining:
            kept.append({**group, "hooks": remaining})
    canonical: dict[str, Any] = {"hooks": [kept_entry if kept_entry is not None else entry]}
    if matcher:
        canonical["matcher"] = matcher
    kept.insert(len(kept) if slot is None else slot, canonical)
    changed = groups != kept
    hooks[event] = kept
    return changed


def merge_settings(settings: Any, probe_command: str, guard_command: str) -> tuple[dict[str, Any], bool]:
    if not isinstance(settings, dict):
        raise ConfigError("settings: the top level is not a JSON object; fix it by hand first")
    hooks = settings.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise ConfigError("settings: hooks is not an object; fix it by hand first")
    changed = _ensure(
        hooks,
        "SessionStart",
        "",
        hook_entry(probe_command, PROBE_TIMEOUT_SECONDS, "Checking the local LLM..."),
        "probe",
    )
    changed = (
        _ensure(
            hooks,
            "PreToolUse",
            GUARD_MATCHER,
            hook_entry(guard_command, GUARD_TIMEOUT_SECONDS),
            "guard",
            LEGACY_GUARD_MATCHERS,
            guard_signature,  # a legacy `hooks guard` line is ours too: it is replaced by the direct form
        )
        or changed
    )
    launcher = probe_command.split(" hooks probe", 1)[0]
    hint_command = (
        "python3 -m safo.merge_hint"
        if launcher == "python3 -m safo"
        else str(Path(launcher).with_name("safo-merge-hint"))
    )
    changed = (
        _ensure(
            hooks,
            "PreToolUse",
            "Bash",
            hook_entry(hint_command, HINT_TIMEOUT_SECONDS),
            "merge-hint",
            signature=merge_hint_signature,
        )
        or changed
    )
    return settings, changed
