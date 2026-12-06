# SPDX-License-Identifier: Apache-2.0
"""Out-of-session, counts-only idle alarm. All failures are silent."""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import json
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


class UnsafeState(OSError):
    """State failed a private-file check."""


def owned(info: os.stat_result) -> bool:
    return info.st_uid == os.getuid()


def state_dir(env: Mapping[str, str]) -> Path:
    return Path(
        env.get("SAFO_IDLEALARM_STATE_DIR")
        or Path(env.get("XDG_STATE_HOME") or Path(env["HOME"]) / ".local/state") / "safo"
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
        value = loads(data)
        if not isinstance(value, dict):
            raise ValueError("invalid state")
        return value
    finally:
        os.close(fd)


def publish(dfd: int, value: dict[str, Any]) -> None:
    name = ".idlealarm-" + secrets.token_hex(16)
    fd = safe_file(dfd, name, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(value, stream)
        os.replace(name, "idlealarm.json", src_dir_fd=dfd, dst_dir_fd=dfd)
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
            os.close(fd)
            fd = -1
            os.replace("idlealarm.log", "idlealarm.log.1", src_dir_fd=dfd, dst_dir_fd=dfd)
            fd = safe_file(dfd, "idlealarm.log", os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_EXCL, capped=False)
        if os.write(fd, data) != len(data):
            raise OSError("short log write")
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


def newest(path: Path) -> int:
    if not path.is_dir():
        raise OSError("transcript directory unavailable")
    found = []
    for root, dirs, files in os.walk(path, followlinks=False, onerror=lambda e: (_ for _ in ()).throw(e)):
        dirs[:] = [d for d in dirs if not (Path(root) / d).is_symlink()]
        for name in files:
            info = (Path(root) / name).stat(follow_symlinks=False)
            if stat.S_ISREG(info.st_mode):
                found.append(info.st_mtime_ns)
    if not found:
        raise OSError("no transcripts")
    return max(found)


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


def check(env: Mapping[str, str], now: float, dry: bool = False, ctx: LocalContext | None = None) -> str:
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
        stamp = newest(Path(env["SAFO_IDLEALARM_TRANSCRIPTS"])) if result.items else 0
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
            state = read_state(dfd)
            if invalid_threshold and not dry:
                log(dfd, "invalid threshold; using 20 minutes")
        if not result.items:
            if state and not dry:
                publish(dfd, {})
            return "no ready cards"
        if now - stamp / 1e9 < threshold * 60:
            return "transcript fresh"
        digest = hashlib.sha256(json.dumps(sorted(x.ident for x in result.items)).encode()).hexdigest()
        identity = {"ready": digest, "transcript": stamp}
        same = state.get("ready") == digest and state.get("transcript") == stamp
        if same and state.get("status") == "alerted":
            return "already alerted"
        attempts = state.get("attempts", 0) if same and state.get("status") == "notify-failed" else 0
        if attempts and (attempts >= 6 or now - state["last_attempt"] < 900):
            return "notify-failed"
        if not dry:
            text = f"{len(result.items)} ready cards; no transcript activity for {threshold} minutes"
            if not attempts:
                log(dfd, text)
            success = False
            with contextlib.suppress(Exception):
                success = notify(text, env)
            if success:
                publish(dfd, {**identity, "status": "alerted"})
            else:
                publish(dfd, {**identity, "status": "notify-failed", "attempts": attempts + 1, "last_attempt": now})
        return "alarm"
    except OSError:
        return "error"
    except Exception:
        if not dry:
            with contextlib.suppress(Exception):
                if dfd is None:
                    dfd = directory(state_dir(env))
                log(dfd, "idle alarm check failed")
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
