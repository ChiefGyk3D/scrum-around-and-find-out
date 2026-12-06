# SPDX-License-Identifier: Apache-2.0
"""Out-of-session, counts-only idle alarm. All failures are silent."""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import json
import math
import os
import secrets
import signal
import stat
import subprocess
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from safo import boardmap
from safo.bounded import loads
from safo.context import LocalContext
from safo.credentials import find_executable, find_gh
from safo.modes import LocalMode, register_local
from safo.ready import LocalFileAdapter, ProjectBoardAdapter, Result, collect

CAP = 4096
LOG_CAP = 65536
SCAN_ENTRIES = 20_000
SCAN_DEPTH = 8
SCAN_SECONDS = 5


class InvalidSchema(ValueError):
    """State has an invalid schema."""


class ScanBudget(OSError):
    """The transcript scan exceeded a budget."""


class UnsafeState(OSError):
    """State failed a private-file check."""


def owned(info: os.stat_result) -> bool:
    return info.st_uid == os.getuid()


def state_dir(env: Mapping[str, str]) -> Path:
    return Path(
        env.get("SAFO_IDLEALARM_STATE_DIR")
        or Path(env.get("XDG_STATE_HOME") or Path(env["HOME"]) / ".local/state") / "safo" / "idlealarm"
    )


def directory(path: Path, *, create: bool = True) -> int:
    # Walk every component by descriptor so no intermediate symlink can redirect state.
    path = path.absolute()
    read_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
    fd = os.open("/", read_flags)
    try:
        for index, part in enumerate(path.parts[1:]):
            flags = read_flags | os.O_NOFOLLOW
            if not create and index == len(path.parts) - 2:
                flags |= getattr(os, "O_NOATIME", 0)
            try:
                child = os.open(part, flags, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(part, 0o700, dir_fd=fd)
                child = os.open(part, read_flags | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        if not owned(info) or info.st_mode & 0o077:
            raise UnsafeState("unsafe state directory")
        return fd
    except BaseException:
        os.close(fd)
        raise


def safe_file(dfd: int, name: str, flags: int, mode: int = 0o600, *, capped: bool = True) -> int:
    fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, mode, dir_fd=dfd)
    info = os.fstat(fd)
    if (
        not stat.S_ISREG(info.st_mode)
        or not owned(info)
        or info.st_nlink != 1
        or info.st_mode & 0o077
        or (capped and info.st_size > CAP)
    ):
        os.close(fd)
        raise UnsafeState("unsafe file")
    return fd


def read_state(dfd: int) -> dict[str, Any]:
    try:
        fd = safe_file(dfd, "idlealarm.json", os.O_RDONLY | getattr(os, "O_NOATIME", 0))
    except FileNotFoundError:
        return {}
    try:
        data = os.read(fd, CAP + 1)
        if len(data) > CAP:
            raise ValueError("state too large")
        try:
            value = loads(data)
        except (ValueError, RecursionError) as exc:
            raise InvalidSchema("invalid state encoding") from exc
        if not isinstance(value, dict):
            raise InvalidSchema("invalid state")
        status = value.get("status")
        required = {
            "quiet": {"version", "status"},
            "alerted": {"version", "status", "ready", "transcript", "alert_time", "observed_monotonic"},
            "claimed": {
                "version",
                "status",
                "ready",
                "transcript",
                "attempts",
                "last_attempt",
                "observed_monotonic",
                "attempt_id",
            },
            "notify-failed": {
                "version",
                "status",
                "ready",
                "transcript",
                "attempts",
                "last_attempt",
                "observed_monotonic",
            },
        }
        keys = required.get(status) if isinstance(status, str) else None
        if keys is None or set(value) not in (keys, keys | {"last_diagnostic"}):
            raise InvalidSchema("invalid state keys")
        if type(value["version"]) is not int or value["version"] != 1:
            raise InvalidSchema("invalid version")
        for name in ("last_diagnostic", "alert_time", "last_attempt", "observed_monotonic"):
            if name in value:
                number = value[name]
                if type(number) not in (int, float) or not 0 <= number <= 253402300799 or not math.isfinite(number):
                    raise InvalidSchema("invalid timestamp")
        if status != "quiet":
            ready = value["ready"]
            stamp = value["transcript"]
            if (
                not isinstance(ready, str)
                or len(ready) != 64
                or any(c not in "0123456789abcdef" for c in ready)
                or type(stamp) is not int
                or not 0 < stamp <= 253402300799000000000
            ):
                raise InvalidSchema("invalid identity")
        if status in ("notify-failed", "claimed") and (
            type(value["attempts"]) is not int or not 1 <= value["attempts"] <= 6
        ):
            raise InvalidSchema("invalid attempts")
        if status == "claimed" and (
            not isinstance(value["attempt_id"], str)
            or len(value["attempt_id"]) != 32
            or any(c not in "0123456789abcdef" for c in value["attempt_id"])
        ):
            raise InvalidSchema("invalid attempt")
        return value
    finally:
        os.close(fd)


class QuarantineExhausted(UnsafeState):
    """All bounded quarantine slots are obstructed."""


def quarantine(dfd: int) -> None:
    """Move invalid state aside without following an obstructing entry."""
    name = "idlealarm.json.bad"
    try:
        info = os.stat(name, dir_fd=dfd, follow_symlinks=False)
    except FileNotFoundError:
        info = None
    if info is not None and not (stat.S_ISREG(info.st_mode) and owned(info) and info.st_nlink == 1):
        try:
            if stat.S_ISDIR(info.st_mode):
                os.rmdir(name, dir_fd=dfd)
            else:
                os.unlink(name, dir_fd=dfd)
        except OSError:
            # Exclusive links prevent overwriting an existing fallback entry.
            candidates = []
            for index in range(1, 101):
                candidate = f"{name}.{index}"
                try:
                    os.link("idlealarm.json", candidate, src_dir_fd=dfd, dst_dir_fd=dfd, follow_symlinks=False)
                except FileExistsError:
                    entry = os.stat(candidate, dir_fd=dfd, follow_symlinks=False)
                    if stat.S_ISREG(entry.st_mode) and owned(entry) and entry.st_nlink == 1:
                        candidates.append((entry.st_mtime_ns, candidate))
                else:
                    os.unlink("idlealarm.json", dir_fd=dfd)
                    return
            if not candidates:
                raise QuarantineExhausted("quarantine slots obstructed") from None
            oldest = min(candidates)[1]
            os.unlink(oldest, dir_fd=dfd)
            os.link("idlealarm.json", oldest, src_dir_fd=dfd, dst_dir_fd=dfd, follow_symlinks=False)
            os.unlink("idlealarm.json", dir_fd=dfd)
            return
    os.replace("idlealarm.json", name, src_dir_fd=dfd, dst_dir_fd=dfd)


def publish(dfd: int, value: dict[str, Any]) -> None:
    name = ".idlealarm-" + secrets.token_hex(16)
    fd = safe_file(dfd, name, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(value, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, "idlealarm.json", src_dir_fd=dfd, dst_dir_fd=dfd)
        os.fsync(dfd)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(name, dir_fd=dfd)


def log(dfd: int, text: str) -> None:
    data = (text + "\n").encode()
    if len(data) > LOG_CAP:
        raise UnsafeState("log entry too large")
    fd = safe_file(dfd, "idlealarm.log", os.O_WRONLY | os.O_APPEND | os.O_CREAT, capped=False)
    try:
        if os.fstat(fd).st_size + len(data) > LOG_CAP:
            try:
                previous = safe_file(dfd, "idlealarm.log.1", os.O_RDONLY, capped=False)
            except FileNotFoundError:
                pass
            else:
                os.close(previous)
            os.fsync(fd)
            os.close(fd)
            fd = -1
            os.replace("idlealarm.log", "idlealarm.log.1", src_dir_fd=dfd, dst_dir_fd=dfd)
            os.fsync(dfd)
            fd = safe_file(dfd, "idlealarm.log", os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_EXCL, capped=False)
        if os.write(fd, data) != len(data):
            raise OSError("short log write")
        os.fsync(fd)
        os.fsync(dfd)
    finally:
        if fd >= 0:
            os.close(fd)


def read_ready(ctx: LocalContext) -> Result:
    env = ctx.env
    path = env.get("SAFO_READY_FILE")
    adapter = (
        LocalFileAdapter(Path(path))
        if path
        else ProjectBoardAdapter(
            boardmap.load(boardmap.map_path(env)),
            boardmap.gh_transport(env, run=ctx.run, gh=find_gh(env, home_ok=True)),
        )
    )
    statuses = {x.strip() for x in env.get("SAFO_READY_STATUSES", "Next").split(",") if x.strip()}
    blocked = env.get("SAFO_OWNER_BLOCKED_FILE")
    return collect(adapter, statuses, Path(blocked) if blocked else None)


def newest(path: Path, deadline: float | None = None) -> int:
    """Find the newest regular file without following links, within fixed budgets."""
    if deadline is None:
        deadline = time.monotonic() + SCAN_SECONDS
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    root = os.open("/", flags)
    stack: list[tuple[tuple[str, ...], int]] = []
    try:
        for part in path.absolute().parts[1:]:
            child = os.open(part, flags, dir_fd=root)
            os.close(root)
            root = child
        stack.append(((), 0))
        maximum = 0
        found = False
        count = 0
        while stack:
            parts, depth = stack.pop()
            fd = os.dup(root)
            try:
                for part in parts:
                    child = os.open(part, flags, dir_fd=fd)
                    os.close(fd)
                    fd = child
                with os.scandir(fd) as entries:
                    for entry in entries:
                        count += 1
                        if count > SCAN_ENTRIES or time.monotonic() >= deadline:
                            raise ScanBudget("scan budget exhausted")
                        info = entry.stat(follow_symlinks=False)
                        if stat.S_ISREG(info.st_mode):
                            maximum = max(maximum, info.st_mtime_ns)
                            found = True
                        elif stat.S_ISDIR(info.st_mode):
                            if depth >= SCAN_DEPTH:
                                raise ScanBudget("scan depth exhausted")
                            stack.append(((*parts, entry.name), depth + 1))
            finally:
                os.close(fd)
        if not found:
            raise OSError("no transcripts")
        return maximum
    finally:
        if root >= 0:
            os.close(root)


def notify(text: str, env: Mapping[str, str]) -> bool:
    child_env = {
        key: env[key]
        for key in ("DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR")
        if key in env
    }
    child_env["PATH"] = "/usr/bin:/bin"
    program = find_executable("notify-send", {**env, "PATH": child_env["PATH"]}, home_ok=True)
    if not program:
        return False
    child = subprocess.Popen(  # noqa: S603 - executable resolved from fixed system paths
        [program, "--", "SAFO idle alarm", text],
        env=child_env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        return child.wait(timeout=3) == 0
    except subprocess.TimeoutExpired:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(child.pid, signal.SIGTERM)
        with contextlib.suppress(subprocess.TimeoutExpired):
            child.wait(timeout=0.5)
        # Kill the group even if its leader exited: descendants may still be alive.
        with contextlib.suppress(ProcessLookupError):
            os.killpg(child.pid, signal.SIGKILL)
        with contextlib.suppress(subprocess.TimeoutExpired):
            child.wait(timeout=0.5)
        return False


def diagnostic(dfd: int, state: dict[str, Any], now: float, text: str) -> dict[str, Any]:
    previous = state.get("last_diagnostic")
    if previous is None or now - previous >= 3600:
        state = {**(state or {"version": 1, "status": "quiet"}), "last_diagnostic": now}
        publish(dfd, state)
        log(dfd, text)
    return state


def check(env: Mapping[str, str], now: float, dry: bool = False, ctx: LocalContext | None = None) -> str:
    deadline = time.monotonic() + SCAN_SECONDS
    dfd = None
    lock = None
    try:
        if ctx is None:
            import datetime
            import io

            ctx = LocalContext(io.StringIO(), env, datetime.datetime.now())
        invalid_threshold = False
        try:
            threshold = int(env.get("SAFO_IDLEALARM_MINUTES", "20"))
            if not 5 <= threshold <= 240:
                raise ValueError("invalid threshold")
        except ValueError:
            threshold = 20
            invalid_threshold = True
        result = read_ready(ctx)
        if result.truncated or result.unreadable:
            raise OSError("incomplete ready data")
        stamp = newest(Path(env["SAFO_IDLEALARM_TRANSCRIPTS"]), deadline) if result.items else 0
        if result.items and (stamp <= 0 or stamp / 1e9 > now + 300):
            raise OSError("invalid transcript timestamp")
        try:
            dfd = directory(state_dir(env), create=not dry)
        except FileNotFoundError:
            if not dry:
                raise
        if dfd is None:
            state = {}
        else:
            if not dry:
                # Check existing files before creating or writing anything.
                for name in ("idlealarm.json", "idlealarm.lock", "idlealarm.log", "idlealarm.log.1"):
                    try:
                        existing = safe_file(dfd, name, os.O_RDONLY, capped=name == "idlealarm.json")
                    except FileNotFoundError:
                        continue
                    os.close(existing)
                lock = safe_file(dfd, "idlealarm.lock", os.O_WRONLY | os.O_CREAT)
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                state = read_state(dfd)
                if any(state.get(name, 0) > now + 300 for name in ("last_diagnostic", "alert_time", "last_attempt")):
                    raise InvalidSchema("future timestamp")
                if (
                    state.get("transcript", 0) > (now + 300) * 1e9
                    or state.get("observed_monotonic", 0) > time.monotonic() + 300
                ):
                    raise InvalidSchema("future timestamp")
            except InvalidSchema:
                if not dry:
                    invalid = safe_file(dfd, "idlealarm.json", os.O_RDONLY)
                    try:
                        os.fsync(invalid)
                    finally:
                        os.close(invalid)
                    quarantine(dfd)
                    os.fsync(dfd)
                state = {}
                if not dry:
                    publish(dfd, {"version": 1, "status": "quiet"})
            if invalid_threshold and not dry:
                state = diagnostic(dfd, state, now, "invalid threshold; using 20 minutes")
        if not result.items:
            if state and not dry and dfd is not None:
                publish(
                    dfd, {"version": 1, "status": "quiet", **{k: state[k] for k in ("last_diagnostic",) if k in state}}
                )
            return "no ready cards"
        if now - stamp / 1e9 < threshold * 60:
            return "transcript fresh"
        digest = hashlib.sha256(json.dumps(sorted(x.ident for x in result.items)).encode()).hexdigest()
        identity = {"ready": digest, "transcript": stamp}
        same = state.get("ready") == digest and state.get("transcript") == stamp
        if same and state.get("status") != "claimed" and now < state.get("alert_time", state.get("last_attempt", now)):
            same = False
        if same and state.get("status") == "alerted":
            return "already alerted"
        if same and state.get("status") == "claimed":
            return "already alerted"
        attempts = state.get("attempts", 0) if same and state.get("status") == "notify-failed" else 0
        if attempts and (attempts >= 6 or now - state["last_attempt"] < 900):
            return "notify-failed"
        if not dry and dfd is not None:
            text = f"{len(result.items)} ready cards; no transcript activity for {threshold} minutes"
            if not attempts:
                log(dfd, text)
            publish(
                dfd,
                {
                    "version": 1,
                    **identity,
                    **{k: state[k] for k in ("last_diagnostic",) if k in state},
                    "status": "claimed",
                    "attempt_id": secrets.token_hex(16),
                    "attempts": attempts + 1,
                    "last_attempt": now,
                    "observed_monotonic": time.monotonic(),
                },
            )
            success = False
            with contextlib.suppress(Exception):
                success = notify(text, env)
            if success:
                publish(
                    dfd,
                    {
                        "version": 1,
                        **identity,
                        **{k: state[k] for k in ("last_diagnostic",) if k in state},
                        "status": "alerted",
                        "alert_time": now,
                        "observed_monotonic": time.monotonic(),
                    },
                )
            else:
                publish(
                    dfd,
                    {
                        "version": 1,
                        **identity,
                        **{k: state[k] for k in ("last_diagnostic",) if k in state},
                        "status": "notify-failed",
                        "attempts": attempts + 1,
                        "last_attempt": now,
                        "observed_monotonic": time.monotonic(),
                    },
                )
        return "alarm"
    except QuarantineExhausted:
        return "error"
    except Exception as error:
        if not dry:
            with contextlib.suppress(Exception):
                if dfd is None:
                    dfd = directory(state_dir(env))
                if lock is None:
                    lock = safe_file(dfd, "idlealarm.lock", os.O_WRONLY | os.O_CREAT)
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                try:
                    diagnostic_state = read_state(dfd)
                except InvalidSchema:
                    return "error"
                message = (
                    "transcript scan budget exhausted: 1"
                    if isinstance(error, ScanBudget)
                    else "idle alarm check failed"
                )
                diagnostic(dfd, diagnostic_state, now, message)
        return "error"
    finally:
        if lock is not None:
            os.close(lock)
        if dfd is not None:
            os.close(dfd)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    sub = parser.add_subparsers(dest="idlealarm_action", required=True)
    sub.add_parser("status")
    sub.add_parser("check").add_argument("--dry-run", action="store_true")


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    dry = args.idlealarm_action == "status" or args.dry_run
    decision = check(ctx.env, time.time(), dry=dry, ctx=ctx)
    if dry:
        ctx.say(decision)
    return 0


register_local(LocalMode("idlealarm", "check the out-of-session idle alarm", add_arguments, run))
