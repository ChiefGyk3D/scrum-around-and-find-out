# SPDX-License-Identifier: Apache-2.0
"""`safo-idle-check`: the never-idle Stop hook (#578). Blocks the end of a turn when fewer than `floor` workers run
(default 6) and ready, unstarted work exists; the reason lists that work. A separate entry point, like `safo-guard`: it
adds no top-level command and touches no frozen guard code. Design and limits: docs/idle-check.md.

Counting is done in code from the host (the subagent registry beside the session transcript and the process table),
never by a model. Every source fails open and loudly: an unreadable source is a `DEGRADED:` line in the message and the
log, never a silent allow and never a block on a guess.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import fcntl
import io
import json
import os
import re
import select
import shlex
import signal
import stat
import subprocess
import sys
import threading
import time
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any, TextIO, cast

from safo import output, trust
from safo.bounded import loads
from safo.ready import QueueScan, QueueSourceAdapter, Result
from safo.stophook import is_real_prompt

IDLE_READ_DEADLINE_SECONDS = 8.0
DEFAULT_FLOOR = 6
DEFAULT_WINDOW = 300.0
GH_TIMEOUT = 10.0
GH_TOTAL = 30.0
GH_WORKERS = 8
DEFAULT_CACHE = 60.0
CACHE_CAP = 16_777_216
INPUT_CAP = 1_048_576
INPUT_WAIT = 2.0
QUEUE_CAP = 1_048_576
HEAD_BYTES = 4096
TAIL_BYTES = 8192
LOG_CAP = 5_000_000
LOCK_WAIT = 0.5
OUTPUT_RESERVE = 0.5
PR_FIELDS = "number,title,headRefName,isDraft,mergeable,reviewDecision,statusCheckRollup,author,isCrossRepository"
DEFAULT_QUEUE = ".local/share/agent-box-dev/QUEUE.md"
DEFAULT_LOG = ".local/share/safo-dev/idle-check.log"
JOB = re.compile(r"daybreak-run|safo-(?:agy|claude|codex)-run")
JOB_MODULES = {"safo.agyrun", "safo.clauderun", "safo.codexrun"}
NEGATED = re.compile(r"\b(?:not|never|isn't|no)\b[^;,.]{0,20}\bready\b")
NOT_READY = ("running", "blocked", "held", "hold", "done", "merged", "waits", "owner", "closed")
Runner = Callable[..., "subprocess.CompletedProcess[str]"]

# Source note kinds that mean the snapshot is incomplete. Unknown kinds fail open too.
INCOMPLETE_NOTE_KINDS = frozenset(
    {"agents", "processes", "workers", "observation", "queue", "repos", "prs", "ready", "config", "transcript"}
)
INFORMATIONAL_NOTE_KINDS: frozenset[str] = frozenset()


def incomplete_notes(notes: tuple[str, ...] | list[str]) -> bool:
    return any(n.partition(":")[0] not in INFORMATIONAL_NOTE_KINDS for n in notes)


def private_dir(path: Path) -> int | None:
    """True when `path` is a directory this user may keep state in. A missing one is created owner-only (each missing
    level made with mode 0o700 and never chmodded afterwards); an existing one is used as it is, never chmodded, and
    refused when it is a symlink, belongs to another user, or is group- or world-writable."""
    missing: list[Path] = []
    here = path
    while True:
        try:
            info = here.lstat()
        except FileNotFoundError:
            missing.append(here)
            if here.parent == here:
                return None
            here = here.parent
            continue
        except OSError:
            return None
        if info.st_uid != os.getuid() or not trust.trusted_directory_chain(here):
            return None
        break
    for level in reversed(missing):
        try:
            os.mkdir(level, 0o700)
        except FileExistsError:
            pass
        except OSError:
            return None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
            os.close(fd)
            return None
        try:
            after_directory_validation(path, fd)
            entry = path.stat(follow_symlinks=False)
            if (entry.st_dev, entry.st_ino) != (info.st_dev, info.st_ino):
                raise OSError("directory changed after validation")
        except BaseException:
            os.close(fd)
            raise
        return fd
    except OSError:
        return None


def after_directory_validation(path: Path, directory_fd: int) -> None:
    """Test seam after validating the directory descriptor."""


def safe_open(
    path: Path | str, flags: int, mode: int = 0o600, *, max_size: int | None = None, dir_fd: int | None = None
) -> int:
    fd = os.open(path, flags | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, mode, dir_fd=dir_fd)
    info = os.fstat(fd)
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_nlink != 1
        or (max_size is not None and info.st_size > max_size)
    ):
        os.close(fd)
        raise OSError("unsafe file")
    return fd


def read_state(path: Path | str, directory_fd: int | None = None) -> bytes:
    fd = safe_open(path, os.O_RDONLY, dir_fd=directory_fd)
    try:
        with os.fdopen(fd, "rb", closefd=False) as fh:
            data = fh.read(INPUT_CAP + 1)
        if len(data) > INPUT_CAP:
            raise OSError("state too large")
        return data
    finally:
        os.close(fd)


def locked(directory: Path | int, wait: float = LOCK_WAIT) -> int | None:
    """An exclusive lock on `idle-policy.lock` in `directory`, tried for LOCK_WAIT seconds; the open descriptor (closing
    it releases the lock), or None when it could not be taken. Never waits without a bound."""
    try:
        fd = safe_open(
            "idle-policy.lock" if isinstance(directory, int) else directory / "idle-policy.lock",
            os.O_WRONLY | os.O_CREAT,
            max_size=65536,
            dir_fd=directory if isinstance(directory, int) else None,
        )
    except OSError:
        return None
    until = time.monotonic() + max(0.0, wait)
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except OSError:
            if time.monotonic() >= until:
                os.close(fd)
                return None
            time.sleep(min(0.01, max(0.0, until - time.monotonic())))


def before_publish(directory_fd: int, name: str) -> None:
    """Test seam immediately before checking the entry to publish."""


def publish_checked(
    directory_fd: int, source: str, target: str, fd: int, cancel: threading.Event | None = None
) -> None:
    before_publish(directory_fd, source)
    entry = os.stat(source, dir_fd=directory_fd, follow_symlinks=False)
    opened = os.fstat(fd)
    if (entry.st_dev, entry.st_ino) != (opened.st_dev, opened.st_ino):
        raise OSError("file changed before publication")
    if cancel is not None and cancel.is_set():
        raise OSError("persistence cancelled")
    os.replace(source, target, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)


def write_private(path: Path | tuple[int, str], data: Any, cancel: threading.Event | None = None) -> None:
    """Publish a checked, newly created private state entry."""
    owned = isinstance(path, Path)
    if isinstance(path, Path):
        directory_fd = private_dir(path.parent)
        if directory_fd is None:
            raise OSError("unsafe directory")
        target = path.name
    else:
        directory_fd, target = path
    name = f"{target}.{os.getpid()}.tmp"
    fd = -1
    created = False
    try:
        fd = safe_open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, max_size=INPUT_CAP, dir_fd=directory_fd)
        created = True
        os.ftruncate(fd, 0)
        with os.fdopen(os.dup(fd), "w") as fh:
            json.dump(data, fh)
        os.fsync(fd)
        publish_checked(directory_fd, name, target, fd, cancel)
        os.fsync(directory_fd)
        created = False
    finally:
        if fd >= 0:
            os.close(fd)
        if created:
            with contextlib.suppress(OSError):
                os.unlink(name, dir_fd=directory_fd)
        if owned:
            os.close(directory_fd)


def bounded(fn: Callable[[threading.Event], Any], budget: float) -> tuple[bool, Any]:
    """Run potentially stalled persistence without holding the decision thread."""
    if budget <= 0:
        return False, None
    completed = threading.Event()
    cancel = threading.Event()
    values: list[Any] = []

    def run() -> None:
        try:
            values.append((True, fn(cancel)))
        except Exception as err:
            values.append((False, err))
        finally:
            completed.set()

    threading.Thread(target=run, daemon=True).start()
    if not completed.wait(None if budget == float("inf") else budget):
        cancel.set()
        return False, None
    ok, value = values[0]
    if not ok:
        raise value
    return True, value


def persistence_budget(deadline: float | None) -> float:
    return max(0.0, deadline - time.monotonic() - OUTPUT_RESERVE) if deadline is not None else float("inf")


def apply_policy(
    result: Result,
    cfg: Mapping[str, Any],
    directory: Path,
    now: float,
    owner_answered: bool,
    deadline: float | None = None,
    before_block: Callable[[], bool] | None = None,
) -> tuple[dict[str, Any], bool]:
    try:
        done, value = bounded(
            lambda cancel: _apply_policy(result, cfg, directory, now, owner_answered, deadline, cancel, before_block),
            persistence_budget(deadline),
        )
    except Exception:
        done = False
    if not done:
        return {"systemMessage": "idle-check DEGRADED: policy deadline reached or state unavailable"}, False
    return cast(tuple[dict[str, Any], bool], value)


def _apply_policy(
    result: Result,
    cfg: Mapping[str, Any],
    directory: Path,
    now: float,
    owner_answered: bool,
    deadline: float | None = None,
    cancel: threading.Event | None = None,
    before_block: Callable[[], bool] | None = None,
) -> tuple[dict[str, Any], bool]:
    """Apply the event-only idle policy and atomically remember counts in a private file."""
    cap = as_int(cfg.get("cap"), 6)
    mode = str(cfg.get("mode", "warn"))
    if mode == "off" or result.workers >= cap or not result.items:
        return {}, False
    first = result.items[0]
    # only the issue number and fixed words: a title is third-party text and never reaches the model
    line = output.line(
        f"idle-check: {len(result.items)} ready; {first.ident}; dispatch ready work before ending the turn"
    )
    if mode != "block" or not owner_answered:
        return {"systemMessage": line}, False
    remaining = float("inf") if deadline is None else deadline - time.monotonic() - OUTPUT_RESERVE
    if remaining <= 0:
        return {"systemMessage": line + " | DEGRADED: policy deadline reached"}, False
    directory_fd = private_dir(directory)
    if directory_fd is None:
        return {"systemMessage": line + " | DEGRADED: policy directory unsafe"}, False
    try:
        remaining = float("inf") if deadline is None else deadline - time.monotonic() - OUTPUT_RESERVE
        if remaining <= 0:
            return {"systemMessage": line + " | DEGRADED: policy deadline reached"}, False
        guard = locked(directory_fd, min(LOCK_WAIT, remaining))
        if guard is None:
            return {"systemMessage": line + " | DEGRADED: policy lock unavailable"}, False
        if deadline is not None and time.monotonic() >= deadline - OUTPUT_RESERVE:
            os.close(guard)
            return {"systemMessage": line + " | DEGRADED: policy deadline reached"}, False
        try:
            path = directory / "idle-policy.json"
            state: dict[str, Any] = {}
            try:
                loaded = loads(read_state(path.name, directory_fd))
                state = loaded if isinstance(loaded, dict) else {}
            except FileNotFoundError:
                pass
            except (OSError, ValueError, TypeError):
                return {"systemMessage": line + " | DEGRADED: policy state unavailable"}, False
            if isinstance(state.get("decision_time"), (int, float)) and state["decision_time"] > now:
                state = {}
                line += " | WARNING: future policy state ignored"
            blocks = [
                float(x) for x in state.get("blocks", []) if isinstance(x, (int, float)) and now - float(x) < 3600
            ]
            min_gap = as_int(cfg.get("min_gap_seconds"), 300)
            decision_time = state.get("decision_time")
            same = (
                state.get("last_hash") == result.state_hash
                and isinstance(decision_time, (int, float))
                and 0 <= now - decision_time < min_gap
            )
            gap = now - float(state.get("last_block", 0)) < min_gap
            capped = len(blocks) >= as_int(cfg.get("max_blocks_per_hour"), 3)
            blocked = not (same or gap or capped)
            if blocked and before_block is not None and not before_block():
                return {"systemMessage": line + " | DEGRADED: log unavailable"}, False
            if blocked:
                blocks.append(now)
            saved = {
                "decision_time": decision_time if same else now,
                "last_hash": result.state_hash,
                "last_block": now if blocked else state.get("last_block", 0),
                "blocks": blocks,
            }
            try:
                write_private((directory_fd, path.name), saved, cancel)
            except OSError:
                return {"systemMessage": line + " | DEGRADED: policy state unavailable"}, False
        finally:
            os.close(guard)
    finally:
        os.close(directory_fd)
    return ({"decision": "block", "reason": line} if blocked else {"systemMessage": line}), blocked


def degraded_notice(env: Mapping[str, str], now: float, text: str, deadline: float | None = None) -> dict[str, str]:
    try:
        done, value = bounded(
            lambda cancel: _degraded_notice(env, now, text, deadline, cancel), persistence_budget(deadline)
        )
        return cast(dict[str, str], value) if done else {"systemMessage": text}
    except Exception:
        return {"systemMessage": text}


def _degraded_notice(
    env: Mapping[str, str],
    now: float,
    text: str,
    deadline: float | None = None,
    cancel: threading.Event | None = None,
) -> dict[str, str]:
    if deadline is not None and time.monotonic() >= deadline - OUTPUT_RESERVE:
        return {"systemMessage": text}
    path = log_path(env).parent / "idle-degraded.json"
    directory_fd = private_dir(path.parent)
    if directory_fd is None:
        return {"systemMessage": text}
    try:
        last = 0.0
        with contextlib.suppress(OSError, ValueError, TypeError):
            data = loads(read_state(path.name, directory_fd))
            last = float(data.get("ts", 0)) if isinstance(data, dict) else 0.0
        if last > 0 and now - last < 3600:
            return {}
        with contextlib.suppress(OSError):
            write_private((directory_fd, path.name), {"ts": now}, cancel)
    finally:
        os.close(directory_fd)
    return {"systemMessage": text}


def transcript_tail(path: str) -> list[bytes]:
    """The whole lines of the last INPUT_CAP bytes of a transcript, read through a window (never the whole file). When
    the window starts inside a line, that cut line is dropped. An unreadable file gives no lines."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as fh:
            info = os.fstat(fh.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise OSError("not a regular file")
            size = info.st_size
            start = max(0, size - INPUT_CAP)
            fh.seek(max(0, start - 1))
            data = fh.read(size - start + (1 if start else 0))
    except OSError as err:
        raise Degraded("transcript: unreadable or unsafe") from err
    if start:
        cut = data[:1] != b"\n"
        data = data[1:]
        if cut:
            _, _, data = data.partition(b"\n")  # the first line began before the window: it is not evidence
    return [x for x in data.splitlines() if x.strip()]


def owner_message_answered(payload: Mapping[str, Any]) -> bool:
    """True only when the bounded transcript tail proves an assistant turn followed the last owner turn. A row that
    cannot be read (malformed, a repeated key, not an object) before that proof is found means False: the hook then
    only warns, it never blocks on a guess."""
    path = payload.get("transcript_path")
    if not isinstance(path, str) or not path:
        return False
    saw_reply = False
    for raw in reversed(transcript_tail(path)):
        try:
            row = loads(raw)
        except ValueError:
            return False
        if not isinstance(row, dict):
            return False
        if row.get("type") == "USER_INPUT" or (not row.get("isMeta") and is_real_prompt(row)):
            return saw_reply
        if row.get("type") in ("assistant", "PLANNER_RESPONSE"):
            saw_reply = True
    return False


class Degraded(Exception):
    """One source could not be read; the text names the source and carries no payload."""


# -- configuration --------------------------------------------------------------------------------


def load_config(env: Mapping[str, str]) -> dict[str, Any]:
    cfg: dict[str, Any] = {}
    path = Path(env.get("HOME", "")) / ".config" / "safo" / "idle-check.json"
    try:
        raw = path.read_bytes()[:INPUT_CAP] if path.exists() else b""
        data = loads(raw) if raw else {}
    except (OSError, ValueError) as err:
        raise Degraded("config: idle-check.json unreadable") from err
    if isinstance(data, dict):
        cfg.update(data)
        idle = data.get("idle")
        if isinstance(idle, dict):
            cfg.update(idle)
    if "SAFO_IDLE_FLOOR" in env:
        cfg["floor"] = env["SAFO_IDLE_FLOOR"]
    if "SAFO_IDLE_WINDOW" in env:
        cfg["window_seconds"] = env["SAFO_IDLE_WINDOW"]
    if "SAFO_IDLE_UNREVIEWED" in env:
        cfg["include_unreviewed"] = env["SAFO_IDLE_UNREVIEWED"] == "1"
    if "SAFO_IDLE_CACHE" in env:
        cfg["cache_seconds"] = env["SAFO_IDLE_CACHE"]
    if "SAFO_IDLE_MODE" in env:
        cfg["mode"] = env["SAFO_IDLE_MODE"]
    if "SAFO_IDLE_CAP" in env:
        cfg["cap"] = env["SAFO_IDLE_CAP"]
    if "SAFO_IDLE_MIN_GAP_SECONDS" in env:
        cfg["min_gap_seconds"] = env["SAFO_IDLE_MIN_GAP_SECONDS"]
    if "SAFO_IDLE_MAX_BLOCKS_PER_HOUR" in env:
        cfg["max_blocks_per_hour"] = env["SAFO_IDLE_MAX_BLOCKS_PER_HOUR"]
    if "SAFO_IDLE_QUEUE" in env:
        cfg["queue_paths"] = [p for p in env["SAFO_IDLE_QUEUE"].split(":") if p]
    if "SAFO_IDLE_TRUSTED" in env:
        cfg["trusted_authors"] = [a.strip() for a in env["SAFO_IDLE_TRUSTED"].split(",") if a.strip()]
    if "SAFO_IDLE_FORKS" in env:
        cfg["allow_forks"] = env["SAFO_IDLE_FORKS"] == "1"
    if "SAFO_IDLE_REPOS" in env:
        cfg["repos"] = [r.strip() for r in env["SAFO_IDLE_REPOS"].split(",") if r.strip()]
    return cfg


def as_int(value: Any, default: int) -> int:
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return default


def as_float(value: Any, default: float) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    return number if number > 0 else default


def tracked_repos(env: Mapping[str, str]) -> list[str]:
    """`hooks.tracking_repos` of ~/.config/safo/agents.yaml, the default repo list."""
    import yaml

    path = Path(env.get("HOME", "")) / ".config" / "safo" / "agents.yaml"
    try:
        data = yaml.safe_load(path.read_bytes()[:INPUT_CAP])
        repos = data["hooks"]["tracking_repos"]
    except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError) as err:
        raise Degraded("repos: none configured and agents.yaml tracking_repos unreadable") from err
    if not isinstance(repos, list):
        raise Degraded("repos: tracking_repos is not a list")
    return [r for r in repos if isinstance(r, str)]


# -- running workers ------------------------------------------------------------------------------


def last_line(path: Path) -> bytes:
    with path.open("rb") as fh:
        size = fh.seek(0, os.SEEK_END)
        fh.seek(max(0, size - TAIL_BYTES))
        lines = [x for x in fh.read().splitlines() if x.strip()]
    return lines[-1] if lines else b""


def finished(path: Path) -> bool:
    try:
        entry = loads(last_line(path))
    except (OSError, ValueError):
        return False
    message = entry.get("message") if isinstance(entry, dict) else None
    return isinstance(message, dict) and entry.get("type") == "assistant" and message.get("stop_reason") == "end_turn"


class WorkerText(str):
    """Worker text with the identity available from its source."""

    pid: int | None
    registry_id: str | None

    def __new__(cls, text: str, pid: int | None = None, registry_id: str | None = None) -> WorkerText:
        obj = super().__new__(cls, text)
        obj.pid = pid
        obj.registry_id = registry_id
        return obj


def reconcile_workers(
    agents: list[str], processes: list[str], kill: Callable[[int, int], None] | None = None
) -> tuple[list[str], list[str]]:
    """Return confident workers and notes; an unidentified registry observation is not capacity."""
    kill = os.kill if kill is None else kill
    confident: dict[tuple[str, str], str] = {}
    for process in processes:
        pid = getattr(process, "pid", None)
        confident[("pid", str(pid)) if pid is not None else ("process", str(len(confident)))] = process
    notes: list[str] = []
    for agent in agents:
        pid = getattr(agent, "pid", None)
        ident = getattr(agent, "registry_id", None)
        if pid is not None:
            try:
                kill(pid, 0)
            except ProcessLookupError:
                continue
            except PermissionError:
                notes.append("observation: worker liveness could not be checked")
                continue
            except OSError:
                notes.append("observation: worker liveness could not be checked")
                continue
            key = ("pid", str(pid))
            if key not in confident:
                notes.append("observation: a registry worker could not be reconciled")
                continue
            confident[key] += "\n" + agent
        elif ident and any(re.search(r"(?<![\w-])" + re.escape(ident) + r"(?![\w-])", p) for p in processes):
            # The matching process is already counted; retain the agent text for PR matching.
            key = next(k for k, p in confident.items() if re.search(r"(?<![\w-])" + re.escape(ident) + r"(?![\w-])", p))
            confident[key] += "\n" + agent
        else:
            notes.append("observation: a registry worker could not be reconciled")
    return list(confident.values()), notes


def count_subagents(transcript: str, now: float, window: float) -> list[str]:
    """The opening text of each subagent of this session that is still running: transcript touched within `window`
    seconds and not ended. Returns that text (the first bytes), used to tell which PRs an agent is on."""
    if not transcript:
        raise Degraded("agents: no transcript_path in the event")
    base = Path(os.path.expanduser(transcript))
    if not base.is_file():
        raise Degraded("agents: transcript not readable")
    folder = base.with_suffix("") / "subagents"
    if not folder.is_dir():
        return []
    texts: list[str] = []
    try:
        for path in sorted(folder.glob("agent-*.jsonl")):
            if now - path.stat().st_mtime > window or finished(path):
                continue
            with path.open("rb") as fh:
                text = fh.read(HEAD_BYTES).decode("utf-8", "replace")
                try:
                    first = loads(text.splitlines()[0])
                    value = first.get("pid") if isinstance(first, dict) else None
                    pid = value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else None
                except (ValueError, IndexError):
                    pid = None
                texts.append(WorkerText(text, pid, path.stem.removeprefix("agent-")))
    except OSError as err:
        raise Degraded("agents: subagent registry unreadable") from err
    return texts


def parent_of(root: Path, pid: str) -> str:
    text = (root / pid / "stat").read_text(errors="replace")
    return text[text.rindex(")") + 1 :].split()[1]


def is_worker(argv: list[str], *, _depth: int = 0) -> bool:
    """Inspect only command positions. A prompt can itself contain a complete worker command."""
    if _depth > 4:
        return False
    # Peel off the launchers used by the runners, keeping each wrapper in the same job chain.
    start = 0
    while start < len(argv):
        name = os.path.basename(argv[start])
        start += 1
        if name in {"systemd-run", "bwrap"}:
            try:
                start = argv.index("--", start) + 1
            except ValueError:
                return False
        elif name == "env" and argv[start : start + 2] == ["-u", "XDG_RUNTIME_DIR"]:
            start += 2
        elif name == "timeout" and start < len(argv) and re.fullmatch(r"\d+(?:\.\d+)?[smhd]?", argv[start]):
            start += 1
        else:
            break
    else:
        return False

    args = argv[start:]
    if re.fullmatch(r"python(?:\d+(?:\.\d+)?)?", name):
        if args[:1] == ["-m"]:
            return len(args) > 1 and args[1] in JOB_MODULES
        return bool(args and JOB.fullmatch(os.path.basename(args[0])))
    if (
        name in {"bash", "sh"}
        and len(args) >= 2
        and args[0].startswith("-")
        and not args[0].startswith("--")
        and "c" in args[0][1:]
    ):
        try:
            inner = shlex.split(args[1])
        except ValueError:
            return False
        return bool(inner) and is_worker(inner, _depth=_depth + 1)
    if name in {"bash", "sh", "node"} and args:
        name, args = os.path.basename(args[0]), args[1:]
    if name in {"codex", "codex.js"}:
        return args[:1] == ["exec"]
    if name in {"agy", "claude"}:
        for arg in args:
            if arg == "--":
                break
            if arg == "-p" or (name == "agy" and arg.partition("=")[0] == "--output-format"):
                return True
        return False
    return JOB.fullmatch(name) is not None


def count_processes(root: Path, me: int | None = None) -> list[str]:
    """Return the top-most process of each detached worker chain, counting launchers and children once."""
    me = os.getpid() if me is None else me
    cands: dict[str, tuple[str, str]] = {}
    try:
        for entry in root.iterdir():
            if not entry.name.isdigit() or int(entry.name) == me:
                continue
            try:
                argv = (entry / "cmdline").read_bytes().decode("utf-8", "replace").rstrip("\0").split("\0")
                if is_worker(argv):
                    cands[entry.name] = (" ".join(argv), parent_of(root, entry.name))
            except (OSError, ValueError, IndexError):
                continue  # a process that exited while the table was read
    except OSError as err:
        raise Degraded("processes: process table unreadable") from err
    return [WorkerText(cmd, int(pid)) for pid, (cmd, ppid) in cands.items() if ppid not in cands or ppid == pid]


# -- ready work -----------------------------------------------------------------------------------


def parse_queue(text: str) -> list[str]:
    """The names of the unstarted items (see queue_refs). The names are for tests; the block reason never shows them."""
    return [name for _, _, name in queue_refs(text)]


def queue_refs(text: str) -> list[tuple[int, int, str]]:
    """Unstarted items as (line number, item number on that line, name): `READY:` lines (split on `;`) and
    dependency-table rows (| item | depends on | state |) whose dependencies are met and that are not running,
    blocked, held or done. Prose lines are ignored."""
    items: list[tuple[int, int, str]] = []
    in_table = False
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if line.upper().startswith("READY:"):
            names = [p.strip() for p in line[6:].split(";") if p.strip()]
            items.extend((number, k, name) for k, name in enumerate(names, 1))
            continue
        if not line.startswith("|"):
            in_table = False
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if cells and cells[0].lower() == "item":
            in_table = True
            continue
        if not in_table or len(cells) < 3 or set(cells[0]) <= set("-: "):
            continue
        name, dep, state = cells[0], cells[1].lower(), cells[2].lower()
        if not name or state.startswith(NOT_READY):
            continue
        says_ready = re.search(r"\bready\b", state) is not None and NEGATED.search(state) is None
        deps_met = dep in ("", "none", "-")
        if says_ready or (deps_met and state in ("", "todo", "queued", "unstarted")):
            items.append((number, 1, name))
    return items


def read_regular(path: str, limit: int) -> bytes:
    """At most `limit` bytes of a regular file, opened without blocking and without following a link (a FIFO or a
    swapped-in symlink must not hang or redirect the hook)."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file")
        with os.fdopen(fd, "rb", closefd=False) as fh:
            return fh.read(limit)
    finally:
        os.close(fd)


def read_queues(paths: list[str]) -> list[str]:
    items: list[str] = []
    for name in paths:
        try:
            raw = read_regular(os.path.expanduser(name), QUEUE_CAP + 1)
        except OSError as err:
            raise Degraded("queue: a queue file is unreadable (missing, not a regular file or a link)") from err
        if len(raw) > QUEUE_CAP:
            raise Degraded(f"queue: a queue file is over {QUEUE_CAP} bytes, so its tail would be missed")
        label = Path(name).name[:40]
        # only where the item is, never its text: queue lines are free text and reach the model as instructions
        items.extend(
            f"queue file {label} line {n}" + (f", item {k}" if k > 1 else "")
            for n, k, _ in queue_refs(raw.decode("utf-8", "replace"))
        )
    return items


def names_pr(text: str, number: int, branch: str) -> bool:
    pattern = rf"(?<![\w/])#{number}(?!\d)|pull/{number}(?!\d)|\bPR #?{number}(?!\d)"
    if re.search(pattern, text) is not None:
        return True
    return bool(branch) and re.search(rf"(?<![\w-]){re.escape(branch)}(?![\w-])", text) is not None


BAD_CHECKS = {"FAILURE", "ERROR", "TIMED_OUT", "STARTUP_FAILURE"}


def is_bad_check(check: Any) -> bool:
    return isinstance(check, dict) and (check.get("conclusion") in BAD_CHECKS or check.get("state") in BAD_CHECKS)


def pr_reasons(pr: dict[str, Any], unreviewed: bool = False) -> list[str]:
    reasons: list[str] = []
    rollup = pr.get("statusCheckRollup")
    if isinstance(rollup, list) and any(is_bad_check(c) for c in rollup):
        reasons.append("failing")
    if pr.get("mergeable") == "CONFLICTING":
        reasons.append("conflicting")
    if unreviewed and not pr.get("isDraft") and pr.get("reviewDecision") in ("REVIEW_REQUIRED", "", None):
        reasons.append("unreviewed")
    return reasons


def fetch_one(repo: str, runner: Runner, cwd: str, deadline: float) -> list[dict[str, Any]] | None:
    left = min(GH_TIMEOUT, deadline - time.monotonic())
    if left <= 0:
        return None
    argv = ["gh", "pr", "list", "--repo", repo, "--state", "open", "--limit", "50", "--json", PR_FIELDS]
    try:
        if runner is subprocess.run:
            popen = subprocess.Popen
            child = popen(
                argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                cwd=cwd,
                start_new_session=True,
            )
            try:
                stdout, _ = child.communicate(timeout=min(left, max(0.0, deadline - time.monotonic())))
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(child.pid, signal.SIGKILL)
                with contextlib.suppress(ProcessLookupError):
                    child.kill()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    child.wait(timeout=min(0.5, max(0.0, deadline - time.monotonic())))
                if child.stdout is not None:
                    child.stdout.close()
                if child.stderr is not None:
                    child.stderr.close()
                return None
            data = loads(stdout, CACHE_CAP) if child.returncode == 0 else None
        else:
            done = runner(argv, capture_output=True, text=True, timeout=left, cwd=cwd, check=False)
            data = loads(done.stdout, CACHE_CAP) if done.returncode == 0 else None
    except (OSError, ValueError, AttributeError, subprocess.SubprocessError):
        return None
    return (
        [p for p in data if isinstance(p, dict) and isinstance(p.get("number"), int)]
        if isinstance(data, list)
        else None
    )


def fetch_prs(
    repos: list[str], runner: Runner, cwd: str, deadline: float | None = None
) -> tuple[list[tuple[str, dict[str, Any]]], list[str]]:
    """Fetch using daemon workers, all sharing the same deadline."""
    until = min(time.monotonic() + GH_TOTAL, deadline if deadline is not None else float("inf"))
    results: list[list[dict[str, Any]] | None] = [None] * len(repos)
    next_index = iter(range(len(repos)))
    lock = threading.Lock()

    def work() -> None:
        while True:
            with lock:
                index = next(next_index, None)
            if index is None or time.monotonic() >= until:
                return
            results[index] = fetch_one(repos[index], runner, cwd, until)

    workers = [threading.Thread(target=work, daemon=True) for _ in range(min(GH_WORKERS, len(repos)))]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(max(0.0, until - time.monotonic()))
    prs = [(repo, p) for repo, got in zip(repos, results, strict=True) for p in got or []]
    failed = [repo for repo, got in zip(repos, results, strict=True) if got is None]
    if not failed:
        return prs, []
    shown = ", ".join(failed[:5]) + (f" and {len(failed) - 5} more" if len(failed) > 5 else "")
    return prs, [f"prs: gh pr list failed or timed out for {len(failed)} of {len(repos)} repos ({shown})"]


def cache_path(env: Mapping[str, str]) -> Path:
    return log_path(env).with_name("idle-check-prs.json")


def cached_prs(
    env: Mapping[str, str], repos: list[str], ttl: float, now: float
) -> list[tuple[str, dict[str, Any]]] | None:
    """The PR list of the last complete scan of exactly these repos, if it is younger than ttl; else None."""
    try:
        data = loads(cache_path(env).read_bytes()[:CACHE_CAP], CACHE_CAP)
        fresh = 0 <= now - float(data["ts"]) <= ttl and data["repos"] == repos
        return [(r, p) for r, p in data["prs"]] if fresh else None
    except (OSError, ValueError, KeyError, TypeError):
        return None  # a missing or damaged cache is a miss, never an error


def slim(pr: dict[str, Any]) -> dict[str, Any]:
    """Only the fields the ready rule reads; the check rollups of a busy PR run to hundreds of KB."""
    keep = {k: pr.get(k) for k in ("number", "title", "headRefName", "isDraft", "mergeable", "reviewDecision")}
    author = pr.get("author")
    keep["author"] = {"login": author.get("login")} if isinstance(author, dict) else None
    keep["isCrossRepository"] = pr.get("isCrossRepository")
    rollup = pr.get("statusCheckRollup")
    keep["statusCheckRollup"] = (
        [{"conclusion": c.get("conclusion"), "state": c.get("state")} for c in rollup if is_bad_check(c)]
        if isinstance(rollup, list)
        else None
    )
    return keep


def store_prs(env: Mapping[str, str], repos: list[str], prs: list[tuple[str, dict[str, Any]]], now: float) -> None:
    with contextlib.suppress(OSError, TypeError, ValueError):
        path = cache_path(env)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(f".{os.getpid()}.tmp")
        tmp.write_text(json.dumps({"ts": now, "repos": repos, "prs": [(r, slim(p)) for r, p in prs]}))
        tmp.replace(path)


def login_key(login: Any) -> str:
    """A login in comparison form: lower case. A GitHub App keeps its `app/` prefix, so `app/x` is never user `x`."""
    return login.strip().lower() if isinstance(login, str) else ""


def trusted_author(repo: str, pr: dict[str, Any], allow: set[str], forks: bool) -> bool:
    """True only for the repo owner or an allowlisted login, and (unless forks are allowed) a PR from the same repo.
    Fails closed: a missing or odd author or fork flag is not trusted. gh pr list has no authorAssociation field."""
    author = pr.get("author")
    login = login_key(author.get("login")) if isinstance(author, dict) else ""
    if not login:
        return False
    fork = pr.get("isCrossRepository")
    if not isinstance(fork, bool) or (fork and not forks):  # a malformed flag is untrusted even when forks are allowed
        return False
    return login == login_key(repo.split("/")[0]) or login in allow


def ready_prs(
    prs: list[tuple[str, dict[str, Any]]],
    busy: str,
    exempt: set[str],
    unreviewed: bool = False,
    allow: set[str] | None = None,
    forks: bool = False,
) -> tuple[list[str], int]:
    """(ready items, count of PRs skipped for an untrusted author). A skipped PR is only counted, never listed."""
    out: list[str] = []
    skipped = 0
    for repo, pr in prs:
        ref = f"{repo}#{pr['number']}"
        why = pr_reasons(pr, unreviewed)
        if not why or ref in exempt or names_pr(busy, pr["number"], str(pr.get("headRefName") or "")):
            continue
        if not trusted_author(repo, pr, allow or set(), forks):
            skipped += 1
            continue
        out.append(f"{ref} ({', '.join(why)})")  # no title, branch or author: they are third-party text
    return out, skipped


# -- the decision ---------------------------------------------------------------------------------


def log_path(env: Mapping[str, str]) -> Path:
    return Path(env.get("SAFO_IDLE_LOG") or Path(env.get("HOME", "")) / DEFAULT_LOG)


def log_row(env: Mapping[str, str], row: dict[str, Any], deadline: float | None = None) -> bool:
    try:
        done, value = bounded(lambda cancel: _log_row(env, row, deadline, cancel), persistence_budget(deadline))
        return bool(done and value)
    except Exception:
        return False


def _log_row(
    env: Mapping[str, str],
    row: dict[str, Any],
    deadline: float | None = None,
    cancel: threading.Event | None = None,
) -> bool:
    if deadline is not None and time.monotonic() >= deadline - OUTPUT_RESERVE:
        return False
    path = log_path(env)
    directory_fd = private_dir(path.parent)
    if directory_fd is None:
        return False
    try:
        fd = safe_open(path.name, os.O_WRONLY | os.O_APPEND | os.O_CREAT, dir_fd=directory_fd)
        try:
            if os.fstat(fd).st_size > LOG_CAP:
                publish_checked(directory_fd, path.name, path.with_suffix(".log.1").name, fd, cancel)
                os.close(fd)
                fd = -1
                fd = safe_open(path.name, os.O_WRONLY | os.O_APPEND | os.O_CREAT, dir_fd=directory_fd)
            payload = (json.dumps(row, sort_keys=True) + "\n").encode()
            if cancel is not None and cancel.is_set():
                return False
            if os.write(fd, payload) != len(payload):
                return False
        finally:
            if fd >= 0:
                os.close(fd)
    except OSError:
        return False
    finally:
        os.close(directory_fd)
    return True


def read_before_deadline(source: Callable[[], Any], deadline: float) -> Any:
    """Bound even a single stalled read; abandoned readers cannot hold the hook open."""
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError
    completed = threading.Event()
    values: list[Any] = []

    def read() -> None:
        try:
            values.append((True, source()))
        except Exception as err:
            values.append((False, err))
        finally:
            completed.set()

    threading.Thread(target=read, daemon=True).start()
    if not completed.wait(left) or time.monotonic() >= deadline:
        raise TimeoutError
    ok, value = values[0]
    if not ok:
        raise value
    return value


def decide(
    payload: dict[str, Any],
    env: Mapping[str, str],
    runner: Runner,
    now: float,
    deadline: float | None = None,
    before_block: Callable[[dict[str, Any]], bool] | None = None,
) -> tuple[dict[str, Any], str, dict[str, Any]]:
    """(output, decision, row fields). Every source failure is reported in the notes, never raised."""
    if deadline is None:
        deadline = time.monotonic() + IDLE_READ_DEADLINE_SECONDS
    read_deadline = deadline - OUTPUT_RESERVE
    try:
        cfg = read_before_deadline(lambda: load_config(env), read_deadline)
    except TimeoutError:
        note = "config: the configuration could not be read in time"
        return (
            degraded_notice(env, now, f"idle-check DEGRADED: {note}", deadline),
            "degraded",
            {"running": None, "ready": None, "floor": None, "degraded": ["config"], "degraded_notes": [note]},
        )
    except Exception:
        note = "config: idle-check.json unreadable"
        return (
            degraded_notice(env, now, f"idle-check DEGRADED: {note}", deadline),
            "degraded",
            {"running": None, "ready": None, "floor": None, "degraded": ["config"], "degraded_notes": [note]},
        )
    if env.get("SAFO_READY_FILE") or "SAFO_IDLE_QUEUE" not in env:
        from safo import boardmap
        from safo.credentials import find_gh
        from safo.ready import LocalFileAdapter, ProjectBoardAdapter, collect, state_hash

        statuses = {x.strip() for x in env.get("SAFO_READY_STATUSES", "Next").split(",") if x.strip()}
        denied = env.get("SAFO_OWNER_BLOCKED_FILE")
        ready_file = env.get("SAFO_READY_FILE")

        def read_ready() -> Result:
            adapter = (
                LocalFileAdapter(Path(ready_file))
                if ready_file
                else ProjectBoardAdapter(
                    boardmap.load(boardmap.map_path(env)),
                    boardmap.gh_transport(env, run=runner, gh=find_gh(env, home_ok=True)),
                    statuses=tuple(sorted(statuses)),
                )
            )
            return collect(adapter, statuses, Path(denied) if denied else None)

        notes: list[str] = []
        try:
            result = read_before_deadline(read_ready, read_deadline)
        except TimeoutError:
            result = Result((), 0, "", truncated=True)
        if result.unreadable:
            notes.append(f"ready: {result.unreadable} cards could not be read")
        if result.truncated:
            notes.append("ready: the card read stopped at its time budget")
        observations: dict[str, list[str]] = {}
        window = as_float(cfg.get("window_seconds"), DEFAULT_WINDOW)
        sources = (
            ("agents", lambda: count_subagents(str(payload.get("transcript_path") or ""), now, window)),
            ("processes", lambda: count_processes(Path(env.get("SAFO_IDLE_PROC") or "/proc"))),
        )
        failures = 0
        for name, source in sources:
            try:
                observations[name] = read_before_deadline(source, read_deadline)
            except TimeoutError:
                notes.append("workers: the worker count could not be read in time")
                failures += 1
            except Degraded as err:
                notes.append(str(err))
                failures += 1
            except Exception:
                notes.append(f"{name}: unexpected failure reading the running workers")
                failures += 1
        busy, worker_notes = reconcile_workers(observations.get("agents", []), observations.get("processes", []))
        notes.extend(worker_notes)
        workers = None if failures else len(busy)
        fields = {
            "running": workers,
            "ready": len(result.items),
            "floor": as_int(cfg.get("cap"), 6),
            "skipped_untrusted": 0,
            "ignored_file_worker_counts": int(bool(ready_file)),
            "degraded": list(dict.fromkeys(n.split(":")[0] for n in notes)),
            "degraded_notes": notes,
        }
        if workers is None or result.unreadable or result.truncated or incomplete_notes(notes):
            text = "idle-check " + "; ".join(f"DEGRADED: {output.line(n)}" for n in notes)
            return degraded_notice(env, now, text, deadline), "degraded", fields
        result = replace(result, workers=workers, state_hash=state_hash([item.ident for item in result.items], workers))
        try:
            answered = read_before_deadline(lambda: owner_message_answered(payload), read_deadline)
        except Exception:
            note = "transcript: owner message check unavailable"
            fields["degraded"] = [*dict.fromkeys(n.split(":")[0] for n in notes), "transcript"]
            fields["degraded_notes"] = [*notes, note]
            return degraded_notice(env, now, f"idle-check DEGRADED: {note}", deadline), "degraded", fields
        answer, blocked = apply_policy(
            result,
            cfg,
            log_path(env).parent,
            now,
            answered,
            deadline,
            (lambda: before_block(fields)) if before_block else None,
        )
        if answer:
            key = "reason" if "reason" in answer else "systemMessage"
            answer[key] += "".join(f" | DEGRADED: {output.line(n)}" for n in notes)
            return answer, "block" if blocked else "warn", fields
        if notes:
            text = "idle-check " + "; ".join(f"DEGRADED: {output.line(n)}" for n in notes)
            return degraded_notice(env, now, text, deadline), "degraded", fields
        return {}, "allow", fields
    return decide_queue(payload, env, runner, now, cfg, deadline, before_block)


def decide_queue(
    payload: dict[str, Any],
    env: Mapping[str, str],
    runner: Runner,
    now: float,
    cfg: Mapping[str, Any],
    deadline: float | None = None,
    before_block: Callable[[dict[str, Any]], bool] | None = None,
) -> tuple[dict[str, Any], str, dict[str, Any]]:
    """The `SAFO_IDLE_QUEUE` input (queue files, open pull requests) decided by the same policy as every other input."""
    if deadline is None:
        deadline = time.monotonic() + IDLE_READ_DEADLINE_SECONDS
    read_deadline = deadline - OUTPUT_RESERVE
    try:
        result, scan = read_before_deadline(
            lambda: QueueSourceAdapter(lambda: scan_queue_sources(payload, env, runner, now, cfg, deadline)).result(),
            read_deadline,
        )
    except TimeoutError:
        result = None
        scan = QueueScan(None, (), ("workers: the worker count could not be read in time",))
    except Exception:
        result = None
        scan = QueueScan(None, (), ("queue: the sources could not be read",))
    if result is None or incomplete_notes(scan.notes):  # incomplete snapshots cannot support a policy decision
        text = "idle-check " + "; ".join(f"DEGRADED: {output.line(n)}" for n in scan.notes)
        if scan.refs:
            text += f"; {len(scan.refs)} ready; {output.line(scan.refs[0])}"
        fields: dict[str, Any] = {
            "running": scan.workers,
            "ready": len(scan.refs),
            "floor": queue_cap(cfg),
            "skipped_untrusted": scan.skipped,
        }
        fields["degraded"] = [n.split(":")[0] for n in scan.notes]
        fields["degraded_notes"] = list(scan.notes)
        notice = degraded_notice(env, now, text, deadline)
        return notice, "degraded", fields
    try:
        answered = read_before_deadline(lambda: owner_message_answered(payload), read_deadline)
    except Exception:
        note = "transcript: owner message check unavailable"
        fields = {
            "running": result.workers,
            "ready": len(result.items),
            "floor": queue_cap(cfg),
            "skipped_untrusted": scan.skipped,
            "degraded": ["transcript"],
            "degraded_notes": [note],
        }
        return degraded_notice(env, now, f"idle-check DEGRADED: {note}", deadline), "degraded", fields
    fields = {"running": result.workers, "ready": len(result.items), "floor": queue_cap(cfg)}
    fields["skipped_untrusted"] = scan.skipped
    fields["degraded"] = [n.split(":")[0] for n in scan.notes]
    fields["degraded_notes"] = list(scan.notes)
    answer, blocked = apply_policy(
        result,
        {**cfg, "cap": queue_cap(cfg)},
        log_path(env).parent,
        now,
        answered,
        deadline,
        (lambda: before_block(fields)) if before_block else None,
    )
    if answer:
        key = "reason" if "reason" in answer else "systemMessage"
        answer[key] += "".join(f" | DEGRADED: {output.line(n)}" for n in scan.notes)
        return answer, "block" if blocked else "warn", fields
    if scan.notes:
        text = "idle-check " + "; ".join(f"DEGRADED: {output.line(n)}" for n in scan.notes)
        return degraded_notice(env, now, text, deadline), "degraded", fields
    return {}, "allow", fields


def queue_cap(cfg: Mapping[str, Any]) -> int:
    """The worker cap of the queue source: `cap` when set, else the older `floor` (SAFO_IDLE_FLOOR) it replaces."""
    return as_int(cfg.get("cap", cfg.get("floor")), DEFAULT_FLOOR)


def scan_queue_sources(
    payload: dict[str, Any],
    env: Mapping[str, str],
    runner: Runner,
    now: float,
    cfg: Mapping[str, Any],
    deadline: float | None = None,
) -> QueueScan:
    """The input of `SAFO_IDLE_QUEUE`: running workers, queue-file items and open pull requests that need work. Every
    source failure is a note, never raised; the idle policy decides what to do with the result."""
    if deadline is None:
        deadline = time.monotonic() + IDLE_READ_DEADLINE_SECONDS
    read_deadline = deadline - OUTPUT_RESERVE
    window = as_float(cfg.get("window_seconds"), DEFAULT_WINDOW)
    notes: list[str] = []
    observations: dict[str, list[str]] = {}
    sources: tuple[tuple[str, Callable[[], list[str]]], ...] = (
        ("agents", lambda: count_subagents(str(payload.get("transcript_path") or ""), now, window)),
        ("processes", lambda: count_processes(Path(env.get("SAFO_IDLE_PROC") or "/proc"))),
    )
    for name, source in sources:  # each source on its own: one failing never hides the other
        try:
            observations[name] = read_before_deadline(source, read_deadline)
        except TimeoutError:
            notes.append("workers: the worker count could not be read in time")
        except Degraded as err:
            notes.append(str(err))
        except Exception:
            notes.append(f"{name}: unexpected failure reading the running workers")
    busy, worker_notes = reconcile_workers(observations.get("agents", []), observations.get("processes", []))
    notes.extend(worker_notes)
    ready: list[str] = []
    try:
        default_queue = [str(Path(env.get("HOME", "")) / DEFAULT_QUEUE)]
        ready.extend(
            read_before_deadline(lambda: read_queues(list(cfg.get("queue_paths", default_queue))), read_deadline)
        )
    except TimeoutError:
        notes.append("queue: the queue could not be read in time")
    except Degraded as err:
        notes.append(str(err))
    repos = cfg.get("repos")
    try:
        repos = repos if isinstance(repos, list) else read_before_deadline(lambda: tracked_repos(env), read_deadline)
    except TimeoutError:
        notes.append("repos: the repositories could not be read in time")
        repos = []
    except Degraded as err:
        notes.append(str(err))
        repos = []
    where = log_path(env).parent
    ttl = as_float(cfg.get("cache_seconds"), DEFAULT_CACHE) if str(cfg.get("cache_seconds")) != "0" else 0.0
    try:
        prs = read_before_deadline(lambda: cached_prs(env, repos, ttl, now), read_deadline) if ttl else None
        if prs is None:
            prs, pr_notes = read_before_deadline(
                lambda: fetch_prs(repos, runner, str(where) if where.is_dir() else env.get("HOME", "/"), read_deadline),
                read_deadline,
            )
            notes += pr_notes
            if ttl and not pr_notes:
                read_before_deadline(
                    lambda: store_prs(env, repos, cast(list[tuple[str, dict[str, Any]]], prs), now), read_deadline
                )
    except TimeoutError:
        notes.append("prs: the pull requests could not be read in time")
        prs = []
    except Exception:
        notes.append("prs: the pull requests could not be read")
        prs = []
    exempt = {x for x in cfg.get("exempt", []) if isinstance(x, str)}
    trusted = cfg.get("trusted_authors")
    allow = {login_key(a) for a in trusted if isinstance(a, str)} if isinstance(trusted, list) else set()
    found, skipped = ready_prs(
        prs, "\n".join(busy), exempt, cfg.get("include_unreviewed") is True, allow, cfg.get("allow_forks") is True
    )
    ready.extend(found)
    unknown = any(n.startswith(("agents:", "processes:", "workers:")) for n in notes)
    return QueueScan(None if unknown else len(busy), tuple(ready), tuple(notes), skipped)


def bounded_output(stream: TextIO, text: str, deadline: float) -> None:
    try:
        fd = stream.fileno()
    except (AttributeError, OSError, io.UnsupportedOperation):
        stream.write(text)
        stream.flush()
        return
    try:
        os.set_blocking(fd, False)
        data = text.encode("utf-8")
        while data:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([], [fd], [], left)[1]:
                return
            try:
                data = data[os.write(fd, data) :]
            except BlockingIOError:
                continue
    except (OSError, ValueError):
        return


def main_with(
    stdin: TextIO,
    stdout: TextIO,
    env: Mapping[str, str],
    runner: Runner = subprocess.run,
    deadline: float | None = None,
) -> int:
    now = time.time()
    stamp = dt.datetime.fromtimestamp(now).strftime("%Y-%m-%dT%H:%M:%S")
    row: dict[str, Any] = {
        "ts": stamp,
        "session": "",
        "running": None,
        "ready": None,
        "floor": None,
        "skipped_untrusted": 0,  # on every log path, including the stop_hook_active and error paths
        "degraded": [],
    }
    if deadline is None:
        deadline = time.monotonic() + IDLE_READ_DEADLINE_SECONDS
    logged_block = False

    def log_block(fields: dict[str, Any]) -> bool:
        nonlocal logged_block
        logged_block = log_row(env, {**row, **fields, "decision": "block"}, deadline)
        return logged_block

    try:
        payload = loads(stdin.read(INPUT_CAP))
        if not isinstance(payload, dict):
            raise ValueError("event is not an object")
        row["session"] = str(payload.get("session_id", ""))[:64]
        if payload.get("stop_hook_active") is True:
            row["decision"] = "active"
            if not log_row(env, row, deadline):
                bounded_output(
                    stdout, json.dumps({"systemMessage": "idle-check DEGRADED: log unavailable"}) + "\n", deadline
                )
            return 0
        out, decision, fields = decide(payload, env, runner, now, deadline, log_block)
        row.update(fields)
    except Exception as err:  # fail open, loudly: a fixed notice with the exception class only
        out = degraded_notice(
            env, now, f"idle-check DEGRADED: {type(err).__name__}; the idle rule was not checked", deadline
        )
        decision = "degraded"
        row["degraded"] = ["input" if isinstance(err, (ValueError, Degraded)) else "unexpected"]
    row["decision"] = decision
    if not logged_block and not log_row(env, row, deadline):
        if "decision" in out:
            out = {"systemMessage": out.get("reason", "idle-check")}
        out["systemMessage"] = out.get("systemMessage", "idle-check") + " | DEGRADED: log unavailable"
    if out:
        bounded_output(stdout, json.dumps(out) + "\n", deadline)
    return 0


def stats(env: Mapping[str, str], out: TextIO) -> int:
    try:
        lines = log_path(env).read_text(errors="replace").splitlines()
    except OSError:
        out.write("idle-check: no log yet\n")
        return 0
    days: dict[str, Counter[str]] = {}
    for line in lines:
        with contextlib.suppress(ValueError, AttributeError, KeyError, TypeError):
            row = loads(line)
            days.setdefault(row["ts"][:10], Counter())[row["decision"]] += 1
    for day in sorted(days):
        c = days[day]
        out.write(f"{day} blocks={c['block']} allows={c['allow']} degraded={c['degraded']} warns={c['warn']}\n")
    return 0


def read_event(stream: TextIO, wait: float = INPUT_WAIT) -> TextIO:
    """The event from a pipe, read in chunks against ONE deadline (`wait` seconds in all). It stops at end of input, at
    the size cap, at the deadline, or as soon as what has arrived is a whole JSON document, so a writer that sends the
    event and keeps the pipe open cannot hold the hook. A terminal or a silent pipe is an empty event (degraded)."""
    if stream.isatty():
        return io.StringIO("")
    until = time.monotonic() + wait
    data = b""
    try:
        fd = stream.fileno()
        while len(data) < INPUT_CAP:
            left = until - time.monotonic()
            if left <= 0 or not select.select([fd], [], [], left)[0]:
                break
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            data += chunk
            with contextlib.suppress(ValueError):
                loads(data)
                break  # a complete document: do not wait for the writer to close
    except (OSError, ValueError):
        pass
    return io.StringIO(data.decode("utf-8", "replace"))


def run() -> None:
    if "--stats" in sys.argv[1:]:
        sys.exit(stats(os.environ, sys.stdout))
    deadline = time.monotonic() + IDLE_READ_DEADLINE_SECONDS
    event = read_event(sys.stdin, min(INPUT_WAIT, max(0.0, deadline - time.monotonic())))
    code = main_with(event, sys.stdout, os.environ, deadline=deadline)
    os._exit(code)


if __name__ == "__main__":
    run()
