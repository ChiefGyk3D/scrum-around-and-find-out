# SPDX-License-Identifier: Apache-2.0
"""Weekly pace reader: the routing mode (`normal` ... `lockdown`, or `unknown`) from the Claude usage cache.

The status line writes `~/.cache/safo/claude-usage.json`: `windows: [{label, used_percent, resets_at, captured_at}]`.
This module reads that file and turns the `weekly` row into numbers and a mode. It never touches the network and never
decides anything about security work: `route` returns Daybreak (`D`) for `security-review` before it looks at the mode.

    elapsed_pct = 100 * (now - (resets_at - 7 days)) / 7 days      clamped to 0..100
    pace        = used_percent / max(elapsed_pct, 5)               1.0 is exactly even

Modes, entered at once and left one level at a time (two readings at least 10 minutes apart below the leave line):

    shift    enter pace >= 0.90        leave pace < 0.80
    lean     enter pace >= 1.00        leave pace < 0.92
    hard     enter pace >= 1.30 or used >= 85      leave pace < 1.15 and used < 80
    lockdown enter any window at 100 percent       leave when no window is at 100 percent

In the first 5 percent of the week the mode is capped at `shift` unless used >= 15 percent. A missing, unreadable,
refused, invalid, stale (over 30 minutes) or rolled-over cache gives `unknown`: the reason is reported, never a guess.
A stale reading is a lower bound (used only grows within a window): if it already puts the mode at `shift` or higher,
that mode is reported with the reason `stale-lower-bound`; a stale low reading stays `unknown`.
The CLI prints one line and always exits 0, so a broken reader can never block a caller.
"""

from __future__ import annotations

import fcntl
import json
import math
import os
import re
import sys
import tempfile
import time
from collections.abc import Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from safo import bounded, highwater, output
from safo.cyber_tier import CYBER_CLASSES, may_use_cyber_tier
from safo.errors import ConfigError
from safo.trust import ReadFailedError, TooLargeError, read_trusted_regular_file

WEEK_SECONDS = 7 * 24 * 3600
STALE_SECONDS = highwater.STALE_SECONDS
FUTURE_SKEW_SECONDS = 5 * 60
LOCK_WAIT_SECONDS = 0.25
STEP_DOWN_GAP_SECONDS = 10 * 60
ELAPSED_FLOOR_PCT = 5.0
EARLY_WEEK_USED_PCT = 15.0
CAP_PCT = 100.0

LADDER = ("normal", "shift", "lean", "hard", "lockdown")
MODES = (*LADDER, "unknown")

SHIFT_ENTER = 0.90
SHIFT_LEAVE = 0.80
LEAN_ENTER = 1.00
LEAN_LEAVE = 0.92
HARD_ENTER = 1.30
HARD_ENTER_USED = 85.0
HARD_LEAVE = 1.15
HARD_LEAVE_USED = 80.0

SECURITY_REVIEW = "security-review"
# Routes: L local model, X Codex general model, D Codex Daybreak tier, C Claude, S script (design section 4.1).
_ROUTES: dict[str, tuple[str, str, str, str, str]] = {  # normal, shift, lean, hard, lockdown
    "public-copy": ("X", "X", "X", "X", "X"),
    "text-local": ("L", "L", "L", "L", "L"),
    "implementer-specified": ("C", "X", "X", "X", "X"),
    "implementer-network": ("C", "C", "C", "C", "C"),
    "implementer-security": ("C", "X", "X", "X", "X"),
    "second-review": ("C", "X", "X", "X", "X"),
    "mechanical": ("C", "C", "C", "L", "X"),
    "design-judgment": ("C", "C", "C", "C", "C"),
    "live-host": ("C", "C", "C", "C", "C"),
    "web-read": ("C", "C", "C", "C", "C"),
    "merge-ci-wait": ("S", "S", "S", "S", "S"),
}
VALID_CLASSES: frozenset[str] = frozenset(_ROUTES) | CYBER_CLASSES
VALID_CLASSES_HINT = (
    "valid classes: "
    + ", ".join(sorted(VALID_CLASSES))
    + " (use implementer-specified, implementer-network, or implementer-security instead of bare implementer)"
)
MAX_CLASS_MARKER_BYTES = 256 * 1024
_CLASS_MARKER_LINE = re.compile(r"^[ \t]*(?:class|task-class)[ \t]*:[ \t]*([^\r\n]*?)[ \t]*$", re.IGNORECASE)
_CLASS_NAME_SHAPE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")


class ClassMarkerError(ValueError):
    """Raised when a brief contains an invalid, oversize, or conflicting class marker."""


def parse_class_marker(text: str) -> str | None:
    """Parse canonical `class: <name>` and legacy `task-class: <name>` markers outside code fences.

    Returns the single validated class name (from `VALID_CLASSES`), or None when no marker is present.
    Raises `ClassMarkerError` on non-string or oversize input, unknown class names, or conflicting markers.
    """
    if type(text) is not str:
        raise ClassMarkerError("brief text must be a string")
    try:
        raw_size = len(text.encode("utf-8"))
    except UnicodeEncodeError:
        raise ClassMarkerError("brief text is not valid UTF-8") from None
    if raw_size > MAX_CLASS_MARKER_BYTES:
        raise ClassMarkerError("brief text exceeds size limit")

    found: set[str] = set()
    fenced = False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            fenced = not fenced
            continue
        if fenced:
            continue
        match = _CLASS_MARKER_LINE.fullmatch(line)
        if match is None:
            continue
        raw_value = match.group(1).strip().lower()
        if not raw_value or _CLASS_NAME_SHAPE.fullmatch(raw_value) is None or raw_value not in VALID_CLASSES:
            raise ClassMarkerError(f"unknown task class in marker; {VALID_CLASSES_HINT}")
        found.add(raw_value)

    if not found:
        return None
    if len(found) > 1:
        raise ClassMarkerError("conflicting class markers in brief")
    return next(iter(found))


def route(task_class: str, mode: object) -> str:
    """The engine for one task class. The security class returns D before the mode is looked at, in any mode."""
    if may_use_cyber_tier(task_class):  # #721: security work and its reports; no other class can reach D
        return "D"
    row = _ROUTES.get(task_class)
    if row is None:
        raise ValueError(f"unknown task class; {VALID_CLASSES_HINT}")
    return row[LADDER.index(mode)] if mode in LADDER else row[LADDER.index("lean")]  # unknown routes like lean


@dataclass(frozen=True)
class Decision:
    mode: str
    reason: str  # "ok" or why the mode is unknown
    pace: float | None = None
    used: float | None = None
    elapsed: float | None = None
    age: float | None = None


STALE_LOWER_BOUND = "stale-lower-bound"  # reason: a stale reading whose used percent alone already gives this mode


def _num(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(value):
        return None
    return float(value)


def _latest(data: object, labels: tuple[str, ...]) -> tuple[Mapping[str, Any] | None, float | None, float | None]:
    """Select by capture time before consulting history, including document-level timestamps."""
    if not isinstance(data, Mapping) or not isinstance(data.get("windows"), Sequence):
        return None, None, None
    captured = bounded.number(data.get("captured_at"))
    latest = stamp = capture = None
    for row in data["windows"]:
        if not isinstance(row, Mapping) or row.get("label") not in labels:
            continue
        when, evidence = highwater.window_times(row.get("captured_at"), captured)
        if when is not None and (stamp is None or when > stamp):
            latest, stamp, capture = row, when, evidence
    return latest, stamp, capture


_WEEKLY = ("wk", "weekly")


def _apply_history(data: object, directory: Path, now: float, persist: bool) -> None:
    """Adjust just the selected fresh rows in the private copy loaded from disk."""
    for field, labels in (("weekly", _WEEKLY), ("five_hour", ("5h", "5hr", "five_hour"))):
        row, stamp, capture = _latest(data, labels)
        if not isinstance(row, dict) or stamp is None or not -FUTURE_SKEW_SECONDS <= now - stamp <= STALE_SECONDS:
            continue
        used, reset = _num(row.get("used_percent")), _num(row.get("resets_at"))
        if used is not None and reset is not None and now < reset <= now + WEEK_SECONDS:
            row["used_percent"] = highwater.clamp(
                directory, "claude-code", field, used, reset, now, persist=persist, captured_at=capture
            )


def _raw_mode(pace: float, used: float, elapsed: float, any_full: bool) -> str:
    if any_full:
        return "lockdown"
    if pace >= HARD_ENTER or used >= HARD_ENTER_USED:
        mode = "hard"
    elif pace >= LEAN_ENTER:
        mode = "lean"
    elif pace >= SHIFT_ENTER:
        mode = "shift"
    else:
        mode = "normal"
    if elapsed < ELAPSED_FLOOR_PCT and used < EARLY_WEEK_USED_PCT and LADDER.index(mode) > 1:
        mode = "shift"  # early-week cap: a spike in the first hours is not a trend
    return mode


def _leave_ok(mode: str, pace: float, used: float, any_full: bool) -> bool:
    if mode == "shift":
        return pace < SHIFT_LEAVE
    if mode == "lean":
        return pace < LEAN_LEAVE
    if mode == "hard":
        return pace < HARD_LEAVE and used < HARD_LEAVE_USED
    if mode == "lockdown":
        return not any_full
    return False


def _unknown(reason: str, age: float | None = None) -> Decision:
    return Decision("unknown", reason, age=age)


def decide(data: object, now: float, state: Mapping[str, Any] | None = None) -> tuple[Decision, dict[str, Any]]:
    """Pure: the cache content, the time and the saved state in; the decision and the new state out."""
    state = dict(state or {})
    row, captured, _ = _latest(data, _WEEKLY)
    if row is None:
        return _unknown("no-weekly-row"), state
    resets, used = _num(row.get("resets_at")), _num(row.get("used_percent"))
    if captured is None or resets is None or used is None:
        return _unknown("bad-field"), state
    age = now - captured
    if age < -FUTURE_SKEW_SECONDS:
        return _unknown("captured-in-future"), state
    if not 0.0 <= used <= CAP_PCT:
        return _unknown("used-out-of-range", age), state
    if now >= resets:
        return _unknown("rolled-over", age), {}  # last week's hysteresis must not carry into the new window
    if resets - now > WEEK_SECONDS:
        return _unknown("resets-too-far", age), state
    stale = age > STALE_SECONDS
    age = max(age, 0.0)
    elapsed = min(max(100.0 * (now - (resets - WEEK_SECONDS)) / WEEK_SECONDS, 0.0), 100.0)
    pace = round(used / max(elapsed, ELAPSED_FLOOR_PCT), 9)
    any_full = isinstance(data, Mapping) and any(
        isinstance(w, Mapping) and (pct := _num(w.get("used_percent"))) is not None and pct >= CAP_PCT
        for w in data["windows"]
    )
    raw = _raw_mode(pace, used, elapsed, any_full)
    if stale:
        # Within one window used percent only grows, so a stale reading is a lower bound: a high mode it already
        # shows is real, a low one proves nothing. Never relax, and never write the hysteresis state from it.
        if LADDER.index(raw) >= LADDER.index("shift"):
            saved = state.get("mode")
            if saved in LADDER and LADDER.index(saved) > LADDER.index(raw):
                raw = saved  # a stale reading never relaxes the saved mode
            return Decision(raw, STALE_LOWER_BOUND, pace, used, elapsed, age), state
        return _unknown("stale", age), state
    cur = state.get("mode")
    pending = _num(state.get("pending_since"))
    if cur not in LADDER or LADDER.index(raw) >= LADDER.index(cur):
        mode, pending = raw, None  # step up immediately
    elif _leave_ok(cur, pace, used, any_full):
        if pending is None:
            mode, pending = cur, now  # first reading below the leave line
        elif now - pending >= STEP_DOWN_GAP_SECONDS:
            mode, pending = LADDER[LADDER.index(cur) - 1], None  # second one, far enough apart: one level down
        else:
            mode = cur
    else:
        mode, pending = cur, None
    new_state = {"mode": mode, "pending_since": pending, "updated": now}
    return Decision(mode, "ok", pace, used, elapsed, age), new_state


def default_cache_path(env: Mapping[str, str] | None = None) -> Path:
    values = os.environ if env is None else env
    given = values.get("XDG_CACHE_HOME", "")
    home = Path(values.get("HOME", str(Path.home())))
    base = Path(given) if given and Path(given).is_absolute() else home / ".cache"
    return base / "safo" / "claude-usage.json"


def default_state_path(env: Mapping[str, str] | None = None) -> Path:
    return highwater.default_path(env).with_name("pace-mode.json")


def read_json_reason(path: Path) -> tuple[object, str | None]:
    """The parsed file and None, or (None, why): `no-cache` when nothing is there, `untrusted-path` when the trust
    check refuses it (a link, another owner, a writable file or a directory shared with others), `too-large` over
    the size limit, `unreadable` for a read failure or content that does not parse.
    A directory writable only by the user's own private group is trusted."""
    try:
        return bounded.loads(read_trusted_regular_file(path, bounded.MAX_BYTES, allow_private_group=True)), None
    except TooLargeError:
        return None, "too-large"
    except ReadFailedError:
        return None, "unreadable"
    except ConfigError:
        return None, ("untrusted-path" if os.path.lexists(path) else "no-cache")
    except (OSError, UnicodeError, ValueError):
        return None, "unreadable"


def read_json(path: Path) -> object:
    """The parsed file, or None when it is missing, unreadable or not JSON (the caller reads that as unknown)."""
    return read_json_reason(path)[0]


def save_state(path: Path, state: Mapping[str, Any]) -> None:
    """Write state with an atomic replace and mode 0600."""
    tmp: Path | None = None
    fd: int | None = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        raw_fd, raw_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
        fd, tmp = raw_fd, Path(raw_name)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = None
            json.dump(state, handle)
        os.replace(tmp, path)
    except OSError:
        if fd is not None:
            os.close(fd)
        if tmp is not None:
            with suppress(OSError):
                tmp.unlink(missing_ok=True)
        raise


def format_line(d: Decision) -> str:
    def fmt(value: float | None, spec: str) -> str:
        return "-" if value is None else format(value, spec)

    line = (
        f"mode={d.mode} pace={fmt(d.pace, '.2f')}{'' if d.pace is None else 'x'} used={fmt(d.used, '.0f')}"
        f" elapsed={fmt(d.elapsed, '.1f')} age={fmt(d.age, '.0f')}"
    )
    return line if d.reason == "ok" else f"{line} reason={d.reason}"


def _json_safe_text(error: BaseException) -> str:
    """The error text with every `::` broken up: `output.line` rewrites `::` to a backslash-x3a, which is not a JSON
    escape, so the JSON error line would not parse. A colon followed by a colon gets a space after it; `:::` becomes
    `: : :`, so no pair survives. json.dumps already escapes the newlines and control characters."""
    return re.sub(r":(?=:)", ": ", str(error))


def read_decision(
    cache: Path | None = None,
    state: Path | None = None,
    *,
    no_state: bool = False,
    now: float | None = None,
    persist: bool = True,
) -> Decision:
    """Read the usage cache and persist the same hysteresis state used by the CLI."""
    state_path = None if no_state else (state or default_state_path())

    def evaluate(write: bool) -> Decision:
        data, why = read_json_reason(cache or default_cache_path())
        saved = read_json(state_path) if state_path else None
        instant = time.time() if now is None else now
        if state_path is not None:
            _apply_history(data, state_path.parent, instant, write)
        decision, new_state = decide(data, instant, saved if isinstance(saved, Mapping) else None)
        if why is not None:
            decision = _unknown(why)
        updated = _num(saved.get("updated")) if isinstance(saved, Mapping) else None
        new_updated = _num(new_state.get("updated"))
        if updated is not None and new_updated is not None and new_updated < updated:
            write = False
        if write and state_path is not None and new_state != (saved if isinstance(saved, Mapping) else {}):
            with suppress(OSError):
                save_state(state_path, new_state)
        return decision

    if not persist or state_path is None:
        return evaluate(False)
    fd = None
    try:
        state_path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        fd = os.open(str(state_path) + ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        deadline = time.monotonic() + LOCK_WAIT_SECONDS
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    return evaluate(False)
                time.sleep(0.01)
        return evaluate(True)
    except OSError:
        return evaluate(False)
    finally:
        if fd is not None:
            os.close(fd)


def current_decision(*, read_only: bool = False) -> Decision | None:
    """Read the guard decision, optionally without changing hysteresis state."""
    try:
        return read_decision(persist=False) if read_only else read_decision()
    except Exception:
        return None


def run(argv: Sequence[str] | None = None, now: float | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="safo-pace", description="Print the weekly pace routing mode on one line.")
    parser.add_argument("--json", action="store_true", help="print the decision as one JSON object")
    parser.add_argument(
        "--cache", type=Path, default=None, help="usage cache (default ~/.cache/safo/claude-usage.json)"
    )
    parser.add_argument("--state", type=Path, default=None, help="hysteresis state (default ~/.local/state/safo)")
    parser.add_argument("--no-state", action="store_true", help="do not read or write the hysteresis state")
    parser.add_argument(
        "--client",
        choices=("claude", "codex", "antigravity"),
        default=None,
        help="provider usage source to inspect (default: claude)",
    )
    parser.add_argument("--codex-home", type=Path, default=None, help="Codex home directory (default ~/.codex)")
    parser.add_argument(
        "--codex-cache",
        type=Path,
        default=None,
        help="dedicated prompt-free Codex strict-0600 quota cache JSON (avoids reading rollout files)",
    )
    parser.add_argument(
        "--codex-cyber-cache",
        type=Path,
        default=None,
        help="dedicated strict-0600 Codex cyber-tier quota cache JSON (default: shares Codex reading)",
    )
    parser.add_argument(
        "--agy-cache",
        type=Path,
        default=None,
        help="Antigravity strict-0600 usage JSON cache (default ~/.cache/safo/antigravity-usage.json)",
    )
    parser.add_argument(
        "--agy-snapshot",
        type=Path,
        default=None,
        help="local documented Antigravity/FAFO quota snapshot JSON for --sync-agy",
    )
    parser.add_argument(
        "--sync-agy",
        action="store_true",
        help="ingest a documented local Antigravity quota snapshot into ~/.cache/safo/antigravity-usage.json (0600)",
    )
    parser.add_argument(
        "--kimi-cache",
        type=Path,
        default=None,
        help="Kimi strict-0600 usage JSON cache (used only with --allow-kimi and --data-class public)",
    )
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--record-outcome", action="store_true", help="record a measured routing outcome")
    parser.add_argument("--tier", help="deterministic tier for --record-outcome")
    parser.add_argument("--model", help="model identifier for --record-outcome")
    parser.add_argument("--rounds", type=int, choices=range(4), help="rounds to clear, or 0 for uncleared")
    parser.add_argument("--escalated", action="store_true", help="the recorded task escalated")
    parser.add_argument("--quota-delta", type=float, help="measured quota change in percentage points")
    actions.add_argument("--report", action="store_true", help="summarize local router outcomes by tier and model")
    actions.add_argument("--advise-lead", action="store_true", help="show advisory lead routing guidance")
    parser.add_argument("--session-id", default="", help="session for --advise-lead")
    actions.add_argument("--balance", action="store_true", help="select the best pool across configured providers")
    parser.add_argument("--file-count", type=int, default=0)
    parser.add_argument("--diff-lines", type=int, default=0)
    parser.add_argument("--target-path", action="append", default=[])
    parser.add_argument("--label", action="append", default=[])
    parser.add_argument(
        "--effort", choices=("XS", "S", "M", "L", "XL"), default="", help="scope for --balance or --record-outcome"
    )
    parser.add_argument("--task-class", default=None, help="task class for --balance")
    parser.add_argument("--author-family", default=None, help="author model family for cross-family review checks")
    parser.add_argument(
        "--data-class",
        choices=("public", "private", "internal", "sensitive"),
        default="private",
        help="data classification for --balance (default: private)",
    )
    parser.add_argument(
        "--allow-kimi",
        action="store_true",
        help="opt in to Kimi pool eligibility for public data only (default: disabled)",
    )
    parser.add_argument(
        "--allow-subq",
        action="store_true",
        help="report SubQ eligibility for public mechanical work when no pool is available (no paid dispatch)",
    )
    parser.add_argument(
        "--local-available",
        action="store_true",
        help="mark the llm-local pool as healthy and available for --balance",
    )
    json_output = False
    try:
        args = parser.parse_args(argv)
        json_output = args.json
        if min(args.file_count, args.diff_lines) < 0:
            parser.error("scope counts must be nonnegative")
        if args.sync_agy and (args.report or args.advise_lead or args.record_outcome):
            parser.error("--sync-agy can only be combined with --balance")
        if args.record_outcome:
            from safo import router, router_telemetry

            if args.tier not in router.TIERS or not args.model or not args.effort or args.rounds is None:
                parser.error("--record-outcome requires a valid --tier, --model, --effort and --rounds")
            try:
                router_telemetry.record(
                    deterministic_tier=args.tier,
                    model=args.model,
                    effort=args.effort,
                    escalated=args.escalated,
                    rounds_to_clear=args.rounds,
                    quota_pct_delta=args.quota_delta,
                )
            except (ValueError, OSError):
                output.write(sys.stdout, '{"error":"outcome-rejected"}' if args.json else "outcome rejected")
                return 1
            output.write(sys.stdout, '{"recorded":true}' if args.json else "Outcome recorded.")
            return 0
        if args.escalated or any(v is not None for v in (args.tier, args.model, args.rounds, args.quota_delta)):
            parser.error("outcome options require --record-outcome")
        if args.report:
            from safo import router_telemetry

            try:
                groups = router_telemetry.report()
            except (ValueError, OSError):
                output.write(sys.stdout, '{"error":"telemetry-unavailable"}' if args.json else "telemetry unavailable")
                return 1
            if args.json:
                output.write(sys.stdout, json.dumps({"groups": groups}))
            elif not groups:
                output.write(sys.stdout, "No routing observations.")
            else:
                for group in groups:
                    output.write(
                        sys.stdout,
                        " ".join(f"{key}={value if value is not None else '-'}" for key, value in group.items()),
                    )
            return 0
        if args.advise_lead:
            from safo import lead_advice

            advice = lead_advice.advise_lead(args.session_id, args.task_class or "")
            if advice:
                output.write(sys.stdout, json.dumps({"advice": advice}) if args.json else advice)
            return 0
        if args.sync_agy:
            from safo import agy_quota

            if args.balance and not args.task_class:
                parser.error("--balance requires --task-class")
            status = agy_quota.run_sync_cli(args, now=now)
            if status or not args.balance:
                return status
            args.agy_cache = args.agy_cache or agy_quota.default_cache_path()
        if args.balance:
            from safo import multipool

            return multipool.run_balance_cli(args, now=now)
        if args.client in ("codex", "antigravity"):
            from safo import multipool

            return multipool.run_client_cli(args, now=now)
        decision = read_decision(args.cache, args.state, no_state=args.no_state, now=now)
        output.write(sys.stdout, json.dumps(decision.__dict__) if args.json else format_line(decision))
    except SystemExit:
        raise
    except Exception as error:  # a broken reader must never block its caller: report unknown, exit 0
        message = (
            json.dumps({"error": _json_safe_text(error)})
            if json_output
            else ("mode=unknown pace=- used=- elapsed=- age=- reason=error")
        )
        output.write(sys.stdout, message)
    return 0


def main() -> None:
    raise SystemExit(run())


if __name__ == "__main__":
    main()
