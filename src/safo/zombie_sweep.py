# SPDX-License-Identifier: Apache-2.0
"""safo-zombie-sweep: read-only /proc sweep for stale shells, hung agents/watchers, and orphaned sleeps (#1260).

Strictly read-only: this module never imports signal or subprocess and never sends any signal to any process.
It inspects /proc for the current effective UID, skips its own PID and ancestor chain, and emits only sanitized
process metadata (pid, ppid, state, elapsed_seconds, category, exe_basename) so command-line secrets or prompts
can never leak into reports.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import stat
import sys
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, NoReturn

from safo import output

DEFAULT_MIN_AGE_SECONDS = 300
DEFAULT_AGENT_MIN_AGE_SECONDS = 1800

MAX_STAT_BYTES = 8192
MAX_CMDLINE_BYTES = 8192
MAX_UPTIME_BYTES = 256
MAX_ANCESTOR_HOPS = 64

Category = Literal["stale_shell", "hung_agent", "hung_watcher", "orphaned_sleep"]
CATEGORIES: tuple[Category, ...] = ("stale_shell", "hung_agent", "hung_watcher", "orphaned_sleep")
_CATEGORY_ORDER: dict[Category, int] = {cat: idx for idx, cat in enumerate(CATEGORIES)}

WATCHER_NAMES: frozenset[str] = frozenset({"safo-wait-ci", "safo-codex-run", "safo-agy-run"})
AGENT_NAMES: frozenset[str] = frozenset({"agy", "codex", "claude"})
SHELL_NAMES: frozenset[str] = frozenset({"bash", "sh", "zsh"})
INTERPRETER_EXACT: frozenset[str] = frozenset({"node", "nodejs", "bun", "deno"})


class SweepError(RuntimeError):
    """Raised when /proc cannot be read safely."""


class _IdentityMismatch(Exception):
    """Internal signal that a /proc entry changed owner or identity mid-read."""


@dataclass(frozen=True)
class _ProcEntry:
    pid: int
    ppid: int
    state: str
    tty_nr: int
    start_ticks: int
    comm: str
    argv: tuple[str, ...]


@dataclass(frozen=True)
class Candidate:
    pid: int
    ppid: int
    state: str
    elapsed_seconds: int
    category: Category
    exe_basename: str

    def to_dict(self) -> dict[str, int | str]:
        return {
            "pid": self.pid,
            "ppid": self.ppid,
            "state": self.state,
            "elapsed_seconds": self.elapsed_seconds,
            "category": self.category,
            "exe_basename": self.exe_basename,
        }


@dataclass(frozen=True)
class SweepResult:
    counts: dict[str, int]
    candidates: tuple[Candidate, ...]
    scanned_count: int
    min_age_seconds: int
    agent_min_age_seconds: int

    def to_dict(self) -> dict[str, object]:
        return {
            "counts": dict(self.counts),
            "candidates": [c.to_dict() for c in self.candidates],
            "scanned_count": self.scanned_count,
            "threshold_seconds": {
                "min_age_seconds": self.min_age_seconds,
                "agent_min_age_seconds": self.agent_min_age_seconds,
            },
        }


def _read_proc_file(
    path: Path | str,
    max_bytes: int,
    *,
    dir_fd: int | None = None,
    expected_uid: int | None = None,
) -> bytes | None:
    """Read a bounded regular file under /proc without following symlinks."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags, dir_fd=dir_fd)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if expected_uid is not None and st.st_uid != expected_uid:
            raise _IdentityMismatch
        chunks: list[bytes] = []
        remaining = max_bytes
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 4096))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(fd)


def _read_proc_entry(pid_dir: Path, pid: int, target_uid: int) -> _ProcEntry | None:
    """Read a /proc/<pid> entry pinned to an open dir_fd with UID and start-time re-verification."""
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        dir_fd = os.open(str(pid_dir), dir_flags)
    except OSError:
        return None
    try:
        dstat = os.fstat(dir_fd)
        if not stat.S_ISDIR(dstat.st_mode) or dstat.st_uid != target_uid:
            return None

        stat_bytes = _read_proc_file("stat", MAX_STAT_BYTES, dir_fd=dir_fd, expected_uid=target_uid)
        if stat_bytes is None:
            return None
        parsed = _parse_stat(stat_bytes)
        if parsed is None:
            return None
        comm, state, ppid, tty_nr, start_ticks = parsed

        cmdline_bytes = _read_proc_file("cmdline", MAX_CMDLINE_BYTES, dir_fd=dir_fd, expected_uid=target_uid)
        argv = _parse_cmdline(cmdline_bytes)

        # Re-verify directory identity, UID, and stat start_ticks to rule out PID reuse mid-read.
        dstat_after = os.fstat(dir_fd)
        if dstat_after.st_uid != target_uid or (dstat_after.st_dev, dstat_after.st_ino) != (
            dstat.st_dev,
            dstat.st_ino,
        ):
            return None
        stat_after_bytes = _read_proc_file("stat", MAX_STAT_BYTES, dir_fd=dir_fd, expected_uid=target_uid)
        if stat_after_bytes is None:
            return None
        parsed_after = _parse_stat(stat_after_bytes)
        if parsed_after is None or parsed_after[4] != start_ticks:
            return None

        return _ProcEntry(
            pid=pid,
            ppid=ppid,
            state=state,
            tty_nr=tty_nr,
            start_ticks=start_ticks,
            comm=comm,
            argv=argv,
        )
    except (OSError, _IdentityMismatch):
        return None
    finally:
        os.close(dir_fd)


def _read_uptime(proc_root: Path) -> float | None:
    raw = _read_proc_file(proc_root / "uptime", MAX_UPTIME_BYTES)
    if raw is None:
        return None
    parts = raw.decode("ascii", errors="replace").split()
    if not parts:
        return None
    try:
        uptime = float(parts[0])
    except ValueError:
        return None
    if not math.isfinite(uptime) or uptime < 0.0:
        return None
    return uptime


def _get_clk_tck() -> float:
    try:
        ticks = float(os.sysconf("SC_CLK_TCK"))
    except (OSError, ValueError, AttributeError):
        return 100.0
    return ticks if math.isfinite(ticks) and ticks > 0.0 else 100.0


def _parse_stat(raw: bytes) -> tuple[str, str, int, int, int] | None:
    text = raw.decode("utf-8", errors="replace")
    lparen = text.find("(")
    rparen = text.rfind(")")
    if lparen < 0 or rparen <= lparen:
        return None
    comm = text[lparen + 1 : rparen]
    fields = text[rparen + 1 :].split()
    if len(fields) <= 19:
        return None
    state = fields[0][:1]
    if not state:
        return None
    try:
        ppid = int(fields[1])
        tty_nr = int(fields[4])
        start_ticks = int(fields[19])
    except ValueError:
        return None
    return comm, state, ppid, tty_nr, start_ticks


def _parse_cmdline(raw: bytes | None) -> tuple[str, ...]:
    if not raw:
        return ()
    parts = raw.split(b"\x00")
    while parts and not parts[-1]:
        parts.pop()
    return tuple(p.decode("utf-8", errors="replace") for p in parts)


def _clean_basename(token: str) -> str:
    if not token:
        return ""
    base = os.path.basename(token)
    if base.startswith("-"):
        base = base.lstrip("-")
    return output.line(base)[:64]


def _is_interpreter(base: str) -> bool:
    return base.startswith("python") or base in INTERPRETER_EXACT


def _resolve_command(argv: tuple[str, ...]) -> tuple[int, str, str | None]:
    """Return (cmd_index, cmd_basename, script_basename) for argv without exposing raw arguments."""
    if not argv:
        return 0, "", None
    idx = 0
    cmd_base = _clean_basename(argv[idx])

    # Unwrap `env [OPTIONS] [NAME=VALUE ...] COMMAND ...`
    if cmd_base == "env":
        idx += 1
        while idx < len(argv):
            tok = argv[idx]
            if tok == "--":
                idx += 1
                break
            if tok in {"-u", "--unset", "-C", "--chdir"}:
                idx += 2
                continue
            if tok.startswith("-") or ("=" in tok and not tok.startswith("/")):
                idx += 1
                continue
            break
        if idx >= len(argv):
            return 0, "env", None
        cmd_base = _clean_basename(argv[idx])

    script_base: str | None = None
    if _is_interpreter(cmd_base):
        scan = idx + 1
        while scan < len(argv):
            tok = argv[scan]
            if tok in {"-c", "-m", "-e", "--eval"}:
                break
            if tok.startswith("-"):
                scan += 1
                continue
            script_base = _clean_basename(tok)
            break

    return idx, cmd_base, script_base


def _classify_process(
    entry: _ProcEntry,
    *,
    elapsed_seconds: int,
    min_age_seconds: int,
    agent_min_age_seconds: int,
) -> tuple[Category, str] | None:
    cmd_idx, cmd_base, script_base = _resolve_command(entry.argv)
    comm_base = _clean_basename(entry.comm)
    is_zombie = entry.state == "Z"

    # 1. Hung watchers (checked before hung agents so safo-codex-run / safo-agy-run classify as watchers).
    watcher_exe: str | None = None
    if (
        cmd_base == "gh"
        and len(entry.argv) >= cmd_idx + 3
        and entry.argv[cmd_idx + 1] == "run"
        and entry.argv[cmd_idx + 2] == "watch"
    ):
        watcher_exe = "gh run watch"
    elif cmd_base in WATCHER_NAMES:
        watcher_exe = cmd_base
    elif script_base in WATCHER_NAMES:
        watcher_exe = script_base
    elif comm_base in WATCHER_NAMES:
        watcher_exe = comm_base

    if watcher_exe is not None:
        if is_zombie or elapsed_seconds >= min_age_seconds:
            return "hung_watcher", watcher_exe
        return None

    # 2. Hung agents.
    agent_exe: str | None = None
    if cmd_base in AGENT_NAMES:
        agent_exe = cmd_base
    elif script_base in AGENT_NAMES:
        agent_exe = script_base
    elif comm_base in AGENT_NAMES:
        agent_exe = comm_base

    if agent_exe is not None:
        if is_zombie or entry.ppid == 1 or elapsed_seconds >= agent_min_age_seconds:
            return "hung_agent", agent_exe
        return None

    # 3. Orphaned sleeps.
    if cmd_base == "sleep" or comm_base == "sleep":
        if entry.ppid == 1 or is_zombie or elapsed_seconds >= min_age_seconds:
            return "orphaned_sleep", "sleep"
        return None

    # 4. Stale shells (detached from TTY and reparented to PID 1).
    shell_exe: str | None = None
    if cmd_base in SHELL_NAMES:
        shell_exe = cmd_base
    elif comm_base in SHELL_NAMES:
        shell_exe = comm_base

    if (
        shell_exe is not None
        and entry.ppid == 1
        and entry.tty_nr == 0
        and (is_zombie or elapsed_seconds >= min_age_seconds)
    ):
        return "stale_shell", shell_exe

    return None


def _ancestor_pids(start_pid: int, entries: Mapping[int, _ProcEntry]) -> set[int]:
    """Collect start_pid and its ancestor chain (> 1) from the parsed process map."""
    ancestors: set[int] = set()
    cur = start_pid
    for _ in range(MAX_ANCESTOR_HOPS):
        if cur <= 0 or cur in ancestors:
            break
        ancestors.add(cur)
        entry = entries.get(cur)
        if entry is None or entry.ppid <= 1:
            break
        cur = entry.ppid
    return ancestors


def sweep(
    *,
    proc_root: Path = Path("/proc"),
    min_age_seconds: int = DEFAULT_MIN_AGE_SECONDS,
    agent_min_age_seconds: int = DEFAULT_AGENT_MIN_AGE_SECONDS,
    now_uptime: float | None = None,
    euid: int | None = None,
    self_pids: Collection[int] | None = None,
    clk_tck: float | None = None,
) -> SweepResult:
    """Scan /proc for the current UID and return categorized zombie/stale process candidates."""
    if min_age_seconds < 0 or agent_min_age_seconds < 0:
        raise ValueError("age thresholds must be non-negative")

    target_uid = os.geteuid() if euid is None else euid
    ticks = _get_clk_tck() if clk_tck is None else clk_tck
    if not math.isfinite(ticks) or ticks <= 0.0:
        ticks = 100.0

    uptime = _read_uptime(proc_root) if now_uptime is None else now_uptime
    if uptime is None or not math.isfinite(uptime) or uptime < 0.0:
        raise SweepError("cannot read system uptime from /proc")

    try:
        names = os.listdir(proc_root)
    except OSError as exc:
        raise SweepError("cannot list /proc directory") from exc

    entries: dict[int, _ProcEntry] = {}
    for name in names:
        if not (name.isascii() and name.isdigit()):
            continue
        pid = int(name)
        entry = _read_proc_entry(proc_root / name, pid, target_uid)
        if entry is not None:
            entries[pid] = entry

    skip = set(self_pids) if self_pids is not None else _ancestor_pids(os.getpid(), entries)

    candidates: list[Candidate] = []
    scanned_count = 0
    for pid in sorted(entries):
        if pid in skip:
            continue
        scanned_count += 1
        entry = entries[pid]
        elapsed = max(0, int(uptime - (entry.start_ticks / ticks)))
        matched = _classify_process(
            entry,
            elapsed_seconds=elapsed,
            min_age_seconds=min_age_seconds,
            agent_min_age_seconds=agent_min_age_seconds,
        )
        if matched is not None:
            category, exe_basename = matched
            candidates.append(
                Candidate(
                    pid=entry.pid,
                    ppid=entry.ppid,
                    state=entry.state,
                    elapsed_seconds=elapsed,
                    category=category,
                    exe_basename=exe_basename,
                )
            )

    candidates.sort(key=lambda c: (_CATEGORY_ORDER[c.category], c.pid))
    counts: dict[str, int] = {cat: 0 for cat in CATEGORIES}
    for candidate in candidates:
        counts[candidate.category] += 1
    counts["total"] = len(candidates)

    return SweepResult(
        counts=counts,
        candidates=tuple(candidates),
        scanned_count=scanned_count,
        min_age_seconds=min_age_seconds,
        agent_min_age_seconds=agent_min_age_seconds,
    )


def format_summary(counts: Mapping[str, int]) -> str:
    """Format the crisp one-line summary string."""

    def _plural(count: int, singular: str, plural: str) -> str:
        return f"{count} {singular if count == 1 else plural}"

    return ", ".join(
        (
            _plural(counts.get("stale_shell", 0), "stale shell", "stale shells"),
            _plural(counts.get("hung_agent", 0), "hung agent", "hung agents"),
            _plural(counts.get("hung_watcher", 0), "hung watcher", "hung watchers"),
            _plural(counts.get("orphaned_sleep", 0), "orphaned sleep", "orphaned sleeps"),
        )
    )


def format_human(result: SweepResult) -> list[str]:
    """Render human-readable lines for a sweep result."""
    lines = [format_summary(result.counts)]
    if result.candidates:
        lines.append(f"{'PID':>7} {'PPID':>7} {'STATE':<5} {'AGE_S':>8} {'CATEGORY':<15} EXE")
        for c in result.candidates:
            lines.append(
                f"{c.pid:>7} {c.ppid:>7} {c.state:<5} {c.elapsed_seconds:>8} {c.category:<15} {c.exe_basename}"
            )
        lines.append("Read-only sweep: no processes were signaled. Review PIDs before killing.")
    return lines


def _non_negative_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("value must be a non-negative integer") from exc
    if parsed < 0:
        raise argparse.ArgumentTypeError("value must be >= 0")
    return parsed


class _SafeArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that never echoes raw argv tokens on parse errors."""

    def error(self, message: str) -> NoReturn:
        _ = message
        output.write(sys.stderr, "safo-zombie-sweep: invalid arguments; pass --help for usage")
        raise SystemExit(2)


def _build_parser() -> argparse.ArgumentParser:
    parser = _SafeArgumentParser(
        prog="safo-zombie-sweep",
        description=(
            "Read-only /proc sweep for stale shells, hung agents, hung watchers, and orphaned sleeps. "
            "Never kills or signals any process."
        ),
    )
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit machine-readable JSON output.")
    parser.add_argument(
        "--min-age-seconds",
        type=_non_negative_int,
        default=DEFAULT_MIN_AGE_SECONDS,
        help=(
            "Minimum age in seconds for orphaned sleeps, hung watchers, and stale shells "
            f"(default: {DEFAULT_MIN_AGE_SECONDS})."
        ),
    )
    parser.add_argument(
        "--agent-min-age-seconds",
        type=_non_negative_int,
        default=DEFAULT_AGENT_MIN_AGE_SECONDS,
        help=f"Minimum age in seconds for idle/hung agent processes (default: {DEFAULT_AGENT_MIN_AGE_SECONDS}).",
    )
    parser.add_argument(
        "--fail-on-found",
        action="store_true",
        help="Exit 1 when one or more candidate processes are found (default: exit 0).",
    )
    return parser


def run_cli(argv: Sequence[str] | None = None) -> int:
    """Entry point for the safo-zombie-sweep console script."""
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        return code if isinstance(code, int) else 2

    try:
        result = sweep(
            min_age_seconds=args.min_age_seconds,
            agent_min_age_seconds=args.agent_min_age_seconds,
        )
    except SweepError as exc:
        output.write(sys.stderr, f"safo-zombie-sweep: {exc}")
        return 2

    if args.as_json:
        output.write(sys.stdout, json.dumps(result.to_dict(), sort_keys=True))
    else:
        for text in format_human(result):
            output.write(sys.stdout, text)

    if args.fail_on_found and result.candidates:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(run_cli())
