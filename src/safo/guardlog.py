# SPDX-License-Identifier: Apache-2.0
"""Where the routing guard keeps its files, and what its log says. Read here by `agents-status`; written by `hooks`.

One JSON object per line in `log.jsonl`, appended by the dispatch guard on every decision. A record holds
`ts`, `decision` (allow, warn or deny), `mode`, `model`, `local_reachable`, `local_step`, `na` and `rules`, the names of
the routing rules the brief broke. It never holds the brief, the description or any other prompt text.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import fcntl
import math
import os
import re
import stat
import time
from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from safo.bounded import MAX_BYTES, loads, read_bounded
from safo.cyber_tier import may_use_cyber_tier

MODES = ("warn", "block")
DEFAULT_MODE = "warn"
DEFAULT_APPEND_LOCK_TIMEOUT = 3.0
# The guard hook has GUARD_TIMEOUT_SECONDS (10 s, safo.hooks) from the host, its own lookups stop 2 s earlier, and the
# log append runs after the decision. A wait of half the host budget is the most an append may take before it risks the
# host killing the hook mid-write, so the clamp is 5 s. A failed append already fails open, so a smaller wait only
# loses a log row under contention. (safo.hooks cannot be imported here; a test pins MAX < GUARD_TIMEOUT_SECONDS.)
MAX_APPEND_LOCK_TIMEOUT = 5.0


def parse_append_lock_timeout(raw: str | None) -> tuple[float, str | None]:
    """Return (seconds, warning). Never raises: this runs at import, on the path before every dispatch."""
    name = "SAFO_APPEND_LOCK_TIMEOUT"
    if raw is None:
        return DEFAULT_APPEND_LOCK_TIMEOUT, None
    try:
        value = float(raw.strip())
    except ValueError:
        return DEFAULT_APPEND_LOCK_TIMEOUT, f"{name} is not a number; using {DEFAULT_APPEND_LOCK_TIMEOUT:g} s"
    if not math.isfinite(value) or value <= 0:
        return (
            DEFAULT_APPEND_LOCK_TIMEOUT,
            f"{name} must be finite and above 0; using {DEFAULT_APPEND_LOCK_TIMEOUT:g} s",
        )
    if value > MAX_APPEND_LOCK_TIMEOUT:
        return MAX_APPEND_LOCK_TIMEOUT, f"{name} is above the {MAX_APPEND_LOCK_TIMEOUT:g} s maximum; using the maximum"
    return value, None


# Appends queue behind a writer instead of failing in half a second; interactive state keeps the short default.
# A bad value falls back and never stops the import. NOTHING is written at import: a write to a full stderr pipe blocks
# for ever, and the guard's budget does not exist yet. The warning text is kept in LOCK_TIMEOUT_WARNING; the guard never
# prints it, and `safo.cli.main` prints it for every other command, after the command has run.
APPEND_LOCK_TIMEOUT, LOCK_TIMEOUT_WARNING = parse_append_lock_timeout(os.environ.get("SAFO_APPEND_LOCK_TIMEOUT"))
LOG_NAME = "log.jsonl"
PROBE_NAME = "probe.json"
MODE_NAME = "mode"
OLD_GUARD_TIMEOUT_SECONDS = 10
GUARD_TIMEOUT_ENV = "SAFO_GUARD_TIMEOUT"


def installed_guard_timeout(env: Mapping[str, str]) -> int:
    """The hook timeout the installed entry declares: SAFO_GUARD_TIMEOUT as a whole number from 1 to 60, else the old
    10 s. Anything else (empty, signed, fractional, non-ASCII digits, out of range) is not believed."""
    raw = env.get(GUARD_TIMEOUT_ENV, "")
    if re.fullmatch(r"[0-9]{1,2}", raw.strip()) is None:
        return OLD_GUARD_TIMEOUT_SECONDS
    value = int(raw.strip())
    return value if 1 <= value <= 60 else OLD_GUARD_TIMEOUT_SECONDS


def _base(env: Mapping[str, str], xdg: str, fallback: tuple[str, ...]) -> Path | None:
    chosen = env.get(xdg, "")
    if chosen and Path(chosen).is_absolute():
        return Path(chosen)
    home = env.get("HOME", "")
    return Path(home).joinpath(*fallback) if home else None


def state_dir(env: Mapping[str, str]) -> Path | None:
    """`$XDG_STATE_HOME/safo/hooks`, else `~/.local/state/safo/hooks`; None when neither is known."""
    base = _base(env, "XDG_STATE_HOME", (".local", "state"))
    return base / "safo" / "hooks" if base else None


def config_dir(env: Mapping[str, str]) -> Path | None:
    """`$XDG_CONFIG_HOME/safo`, else `~/.config/safo`; None when neither is known."""
    base = _base(env, "XDG_CONFIG_HOME", (".config",))
    return base / "safo" if base else None


WARNING = "SAFO routing guard degraded: enforcement may be incomplete; inspect safo hooks status."
_CHECK_WARNINGS = {
    "input-shell": (
        "SAFO routing guard: a shell command could not be checked in time, so it was denied (fail closed); "
        "run it again. If this repeats, inspect safo hooks status."
    ),
    "input-oversize": (
        "SAFO routing guard: the hook event was too large to check, so enforcement for this call may be incomplete; "
        "inspect safo hooks status."
    ),
}
_PROBE_CAUSES = {
    "input-parse": "its event could not be read",
    "input-oversize": "its event was too large",
    "input-args": "its command line could not be read",
    "config": "agents.yaml could not be loaded",
    "probe": "the local model did not answer",
    "state-write": "its result could not be saved",
    "timeout": "it ran out of time",
}


def warning_for(code: str, event: str = "PreToolUse") -> str:
    """The fixed visible warning for a diagnostic: it names the cause. A probe notice (the SessionStart hook) says the
    session probe failed and that nothing was denied; it never reads like a guard denial. Any other code keeps the
    generic WARNING. Fixed text only: no exception text, command or input value."""
    if event == "SessionStart":
        cause = _PROBE_CAUSES.get(code, "it failed")
        return (
            f"SAFO routing guard degraded: the session probe could not finish ({cause}); the local-model status is "
            "unknown for this session. Nothing was denied. Inspect safo hooks status."
        )
    return _CHECK_WARNINGS.get(code, WARNING)


MODEL_IDS = ("sonnet", "haiku", "opus", "unknown")
RULE_IDS = (
    "detached-launch",
    "no-model",
    "unknown-model",
    "approval",
    "approval-unavailable",
    "approval-required",
    "no-local-step",
    "no-issue",
    "issue-unusable",
    "issue-unverified",
    "lead-waits",
    "research-route",
    "research-ladder",
    "pace-route",
    "research-lead",
    "gemini-paid",
    "gemini-material",
)
DIAGNOSTICS = (
    "detached-parse",
    "detached-parse-conservative",
    "detached-config",
    "mode",
    "config",
    "input",  # before #615 the one code for three failures; still valid in old rows, no longer written
    "input-parse",  # the hook's event could not be parsed (or the command line, see input-args)
    "input-oversize",  # the event was over the size cap
    "input-shell",  # the shell check ran out of its time budget (or failed) and the command was denied
    "input-args",  # the hook's own command line could not be parsed
    "timeout",
    "probe",
    "state-write",
    "log-write",
    "unexpected",
    "repo-changed",
    "repo-unbound",
    "pace_route_error",  # the pace routing check raised
    "gemini-deny",  # a model-service rule hit (#364): a denial, not a failure
    "exempted",  # an owner-signed exemption allowed the rules it names (#1084); the row's rules are what was left
    "exemption-ignored",  # an exemptions file or entry was invalid, unsigned or expired and applied nothing (#1084)
    "exemption-write",  # a tool call that would change the exemptions file was denied (#1084)
)
CHECK_MS_CAP = 600_000  # a recorded check duration above this is not a measurement
HEALTH = ("healthy", "degraded", "stale", "unknown")
RECORD_CAP = 2048
FILE_CAP = 4 * 1024 * 1024


def bounded_read(path: Path, limit: int = MAX_BYTES) -> bytes:
    """The whole regular file, or ValueError when it is larger than `limit`.

    Opened without following a symlink and without waiting on a FIFO; the type is judged on the descriptor.
    """
    raw = read_bounded(path, limit + 1)
    if len(raw) > limit:
        raise ValueError("file exceeds size limit")
    return raw


def trusted_dir(folder: Path) -> bool:
    """True when `folder` is a directory owned by the effective user that no other user can write to.

    A lock is a pathname's current inode, and the mode, probe and log files are found by pathname, so whoever can write
    to the directory can unlink and replace them. Judged on the directory itself (a link to it is followed); the
    directories above it are the user's own business.
    """
    try:
        info = os.stat(folder)
    except OSError:
        return False
    return stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o022


def ensure_dir(folder: Path, check_dir: bool = True) -> None:
    """Make `folder` and any missing parents mode 0700 (whatever the umask); PermissionError for an untrusted one.

    Only directories created here are changed; one that already exists keeps its mode and is judged as it is.
    """
    missing: list[Path] = []
    here = folder
    while not here.exists() and here != here.parent:
        missing.append(here)
        here = here.parent
    for created in reversed(missing):
        try:
            os.mkdir(created, 0o700)
        except FileExistsError:
            continue
        # 0o700 is owner-only, and a directory needs the x bit.
        # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
        os.chmod(created, 0o700)
    if check_dir and not trusted_dir(folder):
        raise PermissionError(f"{folder.name}: not owned by this user, or writable by others")


@contextlib.contextmanager
def file_lock(path: Path, check_dir: bool = True, timeout: float = 0.5) -> Iterator[None]:
    ensure_dir(path.parent, check_dir)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("expected regular lock file")
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError("lock busy") from None
                time.sleep(0.01)
        yield
    finally:
        os.close(fd)


def write_text(
    path: Path,
    text: str,
    mode: int = 0o600,
    before_replace: Callable[[], None] | None = None,
    check_dir: bool = True,
) -> None:
    """Exclusive random temp, cleanup, file and directory fsync; callers lock read/modify/write sequences."""
    import tempfile

    ensure_dir(path.parent, check_dir)
    fd, name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temp = Path(name)
    try:
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), mode)
            handle.write(text.encode("utf-8"))
            handle.flush()
            os.fsync(handle.fileno())
        if before_replace is not None:
            before_replace()
        os.replace(temp, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temp.unlink(missing_ok=True)


def mode_health(env: Mapping[str, str]) -> tuple[str, str]:
    folder = config_dir(env)
    if folder is None:
        return DEFAULT_MODE, "unknown"
    if os.path.lexists(folder) and not trusted_dir(folder):
        return DEFAULT_MODE, "degraded"  # a mode file another user could have written is not a block setting
    try:
        text = bounded_read(folder / MODE_NAME, 16).decode("utf-8").strip()
    except FileNotFoundError:
        return DEFAULT_MODE, "healthy"  # never configured: explicit default, not a corrupt block setting
    except (OSError, ValueError, UnicodeError):
        return DEFAULT_MODE, "degraded"
    return (text, "healthy") if text in MODES else (DEFAULT_MODE, "degraded")


def read_mode(env: Mapping[str, str]) -> str:
    return mode_health(env)[0]


def finite_time(value: Any) -> bool:
    return type(value) in (int, float) and 0 <= value <= 253402300799 and math.isfinite(value)


def valid_record(row: Any) -> bool:
    keys = {"ts", "decision", "mode", "model", "local_reachable", "local_step", "na", "rules", "health", "diagnostic"}
    optional = {
        "notice_diagnostic",
        "check_ms",
        "class",
        "pace_mode",
        "route",
        "override",
        "override_digest",
        "override_len",
        "method",
        "signer",
        "downgrade_blocked",
        "weaker_than_enrolled",
        "replay_refused",
        "outage_exception",
        "read_only_issue_exempt",
    }
    if not isinstance(row, dict) or not keys <= set(row) or set(row) - keys - optional:
        return False
    if "notice_diagnostic" in row and (
        row["diagnostic"] != "exempted"
        or row["notice_diagnostic"] not in ("mode", "timeout", "log-write", "probe", "exemption-ignored")
    ):
        return False
    if "signer" in row and (
        type(row["signer"]) is not str
        or re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", row["signer"]) is None
        or row.get("method") != "key"
    ):
        return False
    if "method" in row and row["method"] not in ("key", "token"):
        return False
    if "class" in row or "pace_mode" in row:
        from safo import pace

        if "class" in row and (
            not isinstance(row["class"], str)
            or (row["class"] not in pace._ROUTES and not may_use_cyber_tier(row["class"]))
        ):
            return False
        if "pace_mode" in row and row["pace_mode"] not in pace.MODES:
            return False
    if "route" in row and row["route"] not in ("L", "X", "D", "C", "S"):
        return False
    if any(
        key in row and type(row[key]) is not bool
        for key in (
            "downgrade_blocked",
            "weaker_than_enrolled",
            "replay_refused",
            "outage_exception",
            "read_only_issue_exempt",
        )
    ):
        return False
    if "override" in row and type(row["override"]) is not bool:
        return False
    if "override_digest" in row and (
        not isinstance(row["override_digest"], str) or not re.fullmatch(r"[0-9a-f]{12}", row["override_digest"])
    ):
        return False
    if "override_len" in row and (type(row["override_len"]) is not int or row["override_len"] < 0):
        return False
    if "check_ms" in row and not (
        type(row["check_ms"]) is int
        and 0 <= row["check_ms"] <= CHECK_MS_CAP
        and row["diagnostic"] == "input-shell"  # only a shell check that did not finish has a duration
        and row["health"] != "healthy"
    ):
        return False
    ts = row["ts"]
    try:
        if not isinstance(ts, str) or len(ts) != 19 or dt.datetime.fromisoformat(ts).isoformat() != ts:
            return False
    except ValueError:
        return False
    return (
        row["decision"] in ("allow", "warn", "deny", "error")
        and row["mode"] in MODES
        and row["model"] in (*MODEL_IDS, None)
        and row["health"] in HEALTH
        and row["diagnostic"] in ("", *DIAGNOSTICS)
        and all(type(row[k]) is bool for k in ("local_reachable", "local_step", "na"))
        and isinstance(row["rules"], list)
        and len(row["rules"]) <= len(RULE_IDS)
        and all(type(r) is str and r in RULE_IDS for r in row["rules"])
        and len(set(row["rules"])) == len(row["rules"])
    )


def read_log(path: Path | None) -> list[dict[str, Any]]:
    if path is None:
        return []
    try:
        os.lstat(path)  # read-only: a missing log is "nothing yet", never a reason to create its folder or a lock
    except OSError:
        return []
    if not trusted_dir(path.parent):
        return []
    try:
        with file_lock(path.with_name(path.name + ".lock")):
            raw = bounded_read(path, FILE_CAP)
    except (OSError, ValueError, TimeoutError):
        return []
    rows = []
    for line in raw.splitlines(keepends=True):
        if not line.endswith(b"\n") or len(line) > RECORD_CAP:
            continue
        try:
            row = loads(line)
        except (ValueError, UnicodeError):
            continue
        if valid_record(row):
            rows.append(row)
    return rows


@dataclass(frozen=True)
class GuardCounts:
    total: int
    since: str
    decisions: tuple[tuple[str, int], ...]
    models: tuple[tuple[str, int], ...]
    rules: tuple[tuple[str, int], ...]
    local_steps: int
    marked_na: int
    last_flagged: str
    service_denials: int = 0  # diagnostic gemini-deny: a model-service rule denied the call (#364)
    parse_failures: int = 0  # diagnostics input and input-parse: the hook's input could not be parsed
    oversize_events: int = 0  # diagnostic input-oversize (#615)
    shell_unfinished: int = 0  # diagnostic input-shell: the shell check ran out of time (#615)
    shell_longest_ms: int | None = None  # the longest check_ms among those rows, None when none carried one


def summarise(rows: list[dict[str, Any]]) -> GuardCounts:
    decisions = Counter(str(r.get("decision", "?")) for r in rows)
    models = Counter(str(r.get("model") or "none") for r in rows)
    rules = Counter(str(rule) for r in rows for rule in r["rules"])
    flagged = [r for r in rows if r["rules"]]
    last = (
        f"{str(flagged[-1].get('ts', ''))[11:16]} {', '.join(str(x) for x in flagged[-1]['rules'])}" if flagged else ""
    )
    shell = [r for r in rows if r.get("diagnostic") == "input-shell"]
    durations = [r["check_ms"] for r in shell if "check_ms" in r]
    return GuardCounts(
        len(rows),
        str(rows[0].get("ts", ""))[:10] if rows else "",
        tuple(decisions.most_common()),
        tuple(models.most_common()),
        tuple(sorted(rules.items())),
        sum(1 for r in rows if r.get("local_step") is True),
        sum(1 for r in rows if r.get("na") is True),
        last.strip(),
        sum(1 for r in rows if r.get("diagnostic") == "gemini-deny"),
        sum(1 for r in rows if r.get("diagnostic") in ("input", "input-parse", "input-args")),
        sum(1 for r in rows if r.get("diagnostic") == "input-oversize"),
        len(shell),
        max(durations) if durations else None,
    )


def guard_lines(env: Mapping[str, str]) -> list[str]:
    """The `Routing guard` section of agents-status."""
    folder = state_dir(env)
    rows = read_log(folder / LOG_NAME if folder else None)
    counts = summarise(rows)
    mode, health = mode_health(env)
    last_health = rows[-1]["health"] if rows else "unknown"
    if folder is not None and os.path.lexists(folder) and not trusted_dir(folder):
        last_health = "degraded"
    elif folder is not None:
        try:
            raw = bounded_read(folder / LOG_NAME, FILE_CAP)
            complete_lines = [line for line in raw.splitlines(keepends=True) if line.strip()]
            if len(complete_lines) != len(rows):
                last_health = "degraded"
        except FileNotFoundError:
            pass
        except (OSError, ValueError):
            last_health = "degraded"
    lines = [
        f"Routing guard (mode: {mode})",
        f"  health: {'degraded' if health == 'degraded' else last_health}; counts cover retained history",
    ]
    if not counts.total:
        return [*lines, "  no dispatches logged yet"]
    lines.append(
        f"  {counts.total} dispatches since {counts.since}: " + ", ".join(f"{k} {v}" for k, v in counts.decisions)
    )
    route_errors = sum(r.get("diagnostic") == "pace_route_error" for r in rows)
    if route_errors:
        lines.append(f"  pace routing check errors: {route_errors}")
    if counts.service_denials:
        lines.append(f"  model-service denials: {counts.service_denials}")
    if counts.parse_failures:
        lines.append(f"  input parse failures: {counts.parse_failures}")
    if counts.oversize_events:
        lines.append(f"  oversized events: {counts.oversize_events}")
    if counts.shell_unfinished:
        longest = f" (longest {counts.shell_longest_ms} ms)" if counts.shell_longest_ms is not None else ""
        lines.append(f"  shell checks not finished: {counts.shell_unfinished}{longest}")
    lines.append(
        "  models: "
        + ", ".join(f"{k} {v}" for k, v in counts.models)
        + f"; briefs with a local step {counts.local_steps}, marked n/a {counts.marked_na}"
    )
    if counts.rules:
        lines.append("  rules flagged: " + ", ".join(f"{k} {v}" for k, v in counts.rules))
    if counts.last_flagged:
        lines.append(f"  last flagged: {counts.last_flagged}")
    if any("pace_mode" in row or row.get("diagnostic") == "pace_route_error" for row in rows):
        from safo import pace

        try:
            decision = pace.read_decision(pace.default_cache_path(env), pace.default_state_path(env), persist=False)
        except Exception:
            decision = pace.Decision("unknown", "error")
        if decision.mode == "unknown":
            lines.append(f"  pace: UNKNOWN ({decision.reason}), routing hot")
        else:

            def fmt(value: float | None, spec: str) -> str:
                return "-" if value is None else format(value, spec)

            lines.append(
                f"  pace: mode={decision.mode} pace={fmt(decision.pace, '.2f')}x "
                f"used={fmt(decision.used, '.0f')} elapsed={fmt(decision.elapsed, '.1f')}"
            )
        denied = sum(r["decision"] == "deny" and "pace-route" in r["rules"] for r in rows)
        warned = sum(r["decision"] == "warn" and "pace-route" in r["rules"] for r in rows)
        overrides = sum(r.get("override") is True for r in rows)
        lines.append(f"  pace-route: {denied} denied, {overrides} overrides, {warned} warned")
        now = dt.datetime.now(dt.UTC).replace(tzinfo=None)
        recent_overrides = [dt.datetime.fromisoformat(r["ts"]) for r in rows if r.get("override") is True]
        last_week = sum(now - dt.timedelta(days=7) <= timestamp <= now for timestamp in recent_overrides)
        last_day = sum(now - dt.timedelta(days=1) <= timestamp <= now for timestamp in recent_overrides)
        lines.append(f"  pace-route overrides last 7 days: {last_week}")
        if last_day > 5:
            lines.append(f"  pace-route: MANY OVERRIDES ({last_day} in 24h)")
        pairs = Counter(
            (r["class"], r["route"])
            for r in rows
            if "class" in r and "route" in r and now - dt.timedelta(days=7) <= dt.datetime.fromisoformat(r["ts"]) <= now
        )
        lines.append(
            "  pace-route last 7 days: " + ", ".join(f"{c}:{route}={n}" for (c, route), n in sorted(pairs.items()))
        )
    return lines
