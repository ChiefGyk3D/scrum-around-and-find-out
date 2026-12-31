# SPDX-License-Identifier: Apache-2.0
"""Read-only health check for active pool telemetry and installed routing guards (#1193)."""

from __future__ import annotations

import contextlib
import errno
import math
import os
import selectors
import shlex
import shutil
import signal
import stat
import subprocess
import time
from collections.abc import Mapping, Sequence
from pathlib import Path

from safo import agyhook, bounded, hooks, multipool, pace, poolguard, trust
from safo.errors import ConfigError

REQUIRED_RULES = ("pace-route", "no-local-step", "unknown-model", "no-issue")
_REASONS = frozenset(
    (
        "no-weekly-row",
        "bad-field",
        "captured-in-future",
        "used-out-of-range",
        "rolled-over",
        "resets-too-far",
        "stale",
        "untrusted-path",
        "too-large",
        "unreadable",
        "bad-schema",
        "no-cache",
    )
)
_HARD_POOL_FAILURES = frozenset(
    (
        "no-weekly-row",
        "bad-field",
        "captured-in-future",
        "used-out-of-range",
        "rolled-over",
        "resets-too-far",
        "stale",
        "untrusted-path",
        "too-large",
        "unreadable",
        "bad-schema",
    )
)
_ANTIGRAVITY_GUARD_MATCHERS = frozenset((hooks.GUARD_MATCHER, *hooks.LEGACY_GUARD_MATCHERS, ".*"))
_CODEX_GUARD_MATCHERS = frozenset((hooks.GUARD_MATCHER, *hooks.LEGACY_GUARD_MATCHERS, "*", ".*"))
_SUBPROCESS_ENV_KEYS = ("PATH", "HOME", "LANG", "TMPDIR")
_PROBE_TIMEOUT_SECONDS = 2.0
_PROBE_MAX_BYTES = 65_536
_GROUP_OR_OTHER_WRITE = stat.S_IWGRP | stat.S_IWOTH
_O_DIR = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
_O_FILE = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)


class _HookTrustError(ValueError):
    """Raised when a hook config or launcher fails descriptor/ownership/mode trust verification."""


def routing_status(decision: pace.Decision | None, rules: tuple[str, ...], now: float) -> tuple[bool, str]:
    """Report only validated decision fields and known failure reasons."""
    del now  # Decision.age is measured at the time the decision was made.
    for rule in REQUIRED_RULES:
        if rule not in rules:
            return False, f"ROUTING FAIL: installed guard lacks rule {rule}"
    if decision is None:
        reason = "check failed"
    elif decision.age is not None and decision.age > pace.STALE_SECONDS:
        reason = "stale"
    elif decision.mode == "unknown":
        reason = (
            "pace cache missing"
            if decision.reason == "no-cache"
            else (decision.reason if decision.reason in _REASONS else "invalid reason")
        )
    elif decision.mode not in pace.LADDER:
        reason = "invalid mode"
    else:
        fields = [f"Routing: PASS mode={decision.mode}"]
        for name, value, spec, suffix in (
            ("pace", decision.pace, ".2f", "x"),
            ("used", decision.used, ".0f", "%"),
            ("elapsed", decision.elapsed, ".0f", "%"),
        ):
            if isinstance(value, int | float) and not isinstance(value, bool) and math.isfinite(value):
                fields.append(f"{name}={value:{spec}}{suffix}")
        return True, " ".join(fields)
    return False, f"ROUTING FAIL: pace UNKNOWN ({reason}); routing as hot"


def _home_path(env: Mapping[str, str] | None = None) -> Path:
    values = os.environ if env is None else env
    raw = values.get("HOME", "")
    return Path(raw) if raw else Path.home()


def _cache_base(env: Mapping[str, str] | None = None) -> Path:
    values = os.environ if env is None else env
    given = values.get("XDG_CACHE_HOME", "")
    if given and Path(given).is_absolute():
        return Path(given)
    return _home_path(values) / ".cache"


def settings_path() -> Path:
    return _home_path() / ".claude" / "settings.json"


def antigravity_hooks_paths(env: Mapping[str, str] | None = None) -> tuple[Path, ...]:
    """User-home Antigravity hook config paths in precedence order (never cwd)."""
    home = _home_path(env)
    return (
        home / ".gemini" / "antigravity-cli" / "hooks.json",
        home / ".agents" / "hooks.json",
        home / ".gemini" / "config" / "hooks.json",
        home / ".gemini" / "config" / "plugins" / "safo" / "hooks.json",
    )


def codex_hooks_path(env: Mapping[str, str] | None = None) -> Path:
    """User-home Codex hook config path."""
    return multipool.default_codex_home(env) / "hooks.json"


def _probe_env(env: Mapping[str, str] | None = None) -> dict[str, str]:
    values = os.environ if env is None else env
    return {k: v for k, v in values.items() if k in _SUBPROCESS_ENV_KEYS or k.startswith(("LC_", "XDG_"))}


def _open_trusted_file_nofollow(path: Path, *, allow_root: bool = True) -> int:
    """Open an absolute path component-by-component with O_NOFOLLOW and verify directory and file trust."""
    raw = os.fspath(path)
    if not raw or "\x00" in raw or not os.path.isabs(raw):
        raise _HookTrustError("untrusted path")
    parts = Path(raw).parts
    if len(parts) < 2 or any(part in ("", ".", "..") for part in parts[1:]):
        raise _HookTrustError("untrusted path")
    dir_fd = -1
    file_fd = -1
    try:
        try:
            dir_fd = os.open(parts[0], _O_DIR)
            trust._check_directory(dir_fd, allow_private_group=True)
            for part in parts[1:-1]:
                nxt = os.open(part, _O_DIR, dir_fd=dir_fd)
                os.close(dir_fd)
                dir_fd = nxt
                trust._check_directory(dir_fd, allow_private_group=True)
            file_fd = os.open(parts[-1], _O_FILE, dir_fd=dir_fd)
        except FileNotFoundError:
            raise
        except (ConfigError, OSError):
            raise _HookTrustError("untrusted path") from None
        finally:
            if dir_fd != -1:
                os.close(dir_fd)
                dir_fd = -1

        try:
            trust._check_file(file_fd, allow_root=allow_root, allow_private_group_file=True)
        except (ConfigError, OSError):
            raise _HookTrustError("untrusted file mode or owner") from None
        return file_fd
    except BaseException:
        if file_fd != -1:
            with contextlib.suppress(OSError):
                os.close(file_fd)
        raise


def _read_hook_json_trusted(path: Path) -> object:
    """Read a hook JSON file strictly with O_NOFOLLOW, trusted ancestors, owner/mode checks, and size cap."""
    fd = _open_trusted_file_nofollow(path, allow_root=True)
    try:
        st = os.fstat(fd)
        if st.st_size > bounded.MAX_BYTES:
            raise _HookTrustError("hook config too large")
        chunks: list[bytes] = []
        total = 0
        while total <= bounded.MAX_BYTES:
            chunk = os.read(fd, min(65_536, bounded.MAX_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > bounded.MAX_BYTES:
            raise _HookTrustError("hook config too large")
        return bounded.loads(b"".join(chunks), bounded.MAX_BYTES)
    finally:
        os.close(fd)


def _check_ancestors_trusted(path: Path) -> bool:
    """Verify every directory component strictly above `path` via O_NOFOLLOW and trust._check_directory."""
    raw = os.fspath(path)
    if not raw or "\x00" in raw or not os.path.isabs(raw):
        return False
    parts = Path(raw).parts
    if len(parts) < 2 or any(part in ("", ".", "..") for part in parts[1:]):
        return False
    dir_fd = -1
    try:
        dir_fd = os.open(parts[0], _O_DIR)
        trust._check_directory(dir_fd, allow_private_group=True)
        for part in parts[1:-1]:
            nxt = os.open(part, _O_DIR, dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = nxt
            trust._check_directory(dir_fd, allow_private_group=True)
        return True
    except (ConfigError, OSError):
        return False
    finally:
        if dir_fd != -1:
            os.close(dir_fd)


def _verify_trusted_executable(command: str, env: Mapping[str, str] | None = None) -> str | None:
    """Resolve `command` and verify both link and resolved target are regular, owned by {0, euid}, non-writable,
    executable, and located under trusted ancestors (permitting sticky root-owned /tmp)."""
    if not command or "\x00" in command:
        return None
    if os.path.isabs(command):
        candidate = Path(command)
    else:
        if "/" in command:
            return None
        values = os.environ if env is None else env
        raw_path = values.get("PATH", "")
        safe_entries = [entry for entry in raw_path.split(os.pathsep) if entry and os.path.isabs(entry)]
        if not safe_entries:
            return None
        found = shutil.which(command, path=os.pathsep.join(safe_entries))
        if found is None or not os.path.isabs(found):
            return None
        candidate = Path(found)

    if not _check_ancestors_trusted(candidate):
        return None
    uid = os.geteuid()
    try:
        leaf_st = os.lstat(candidate)
    except OSError:
        return None
    if stat.S_ISLNK(leaf_st.st_mode):
        if leaf_st.st_uid not in (uid, 0):
            return None
        try:
            resolved = candidate.resolve(strict=True)
        except OSError:
            return None
    else:
        resolved = candidate

    try:
        fd = _open_trusted_file_nofollow(resolved, allow_root=True)
    except (FileNotFoundError, _HookTrustError):
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or not (st.st_mode & 0o111):
            return None
        if not os.access(resolved, os.X_OK):
            return None
        return os.fspath(resolved)
    finally:
        os.close(fd)


def _kill_process_group(pid: int) -> None:
    with contextlib.suppress(ProcessLookupError, OSError):
        os.killpg(pid, signal.SIGKILL)


def _probe_guard_launcher(launcher: Sequence[str], env: Mapping[str, str] | None = None) -> tuple[bool, str]:
    """Run `[resolved_bin, *rest, '--rules']` in an isolated session with bounded stdout and monotonic timeout."""
    if not launcher:
        return False, "ROUTING FAIL: installed guard hook or executable unavailable"
    resolved_bin = _verify_trusted_executable(launcher[0], env=env)
    if resolved_bin is None:
        return False, "ROUTING FAIL: installed guard executable is missing or untrusted"

    if list(launcher[:3]) == ["python3", "-m", "safo.guard"]:
        argv = [resolved_bin, "-E", "-P", *launcher[1:], "--rules"]
    else:
        argv = [resolved_bin, *launcher[1:], "--rules"]
    proc = subprocess.Popen(  # noqa: S603 - verified trusted installed guard launcher
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        cwd="/",
        env=_probe_env(env),
    )
    if proc.stdout is None:
        _kill_process_group(proc.pid)
        return False, "ROUTING FAIL: installed guard rule probe failed"
    selector = selectors.PollSelector()
    buf = bytearray()
    deadline = time.monotonic() + _PROBE_TIMEOUT_SECONDS
    timed_out = False
    overflow = False
    try:
        fd = proc.stdout.fileno()
        os.set_blocking(fd, False)
        selector.register(fd, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            events = selector.select(timeout=remaining)
            if not events:
                if time.monotonic() >= deadline:
                    timed_out = True
                    break
                continue
            try:
                chunk = os.read(fd, min(8192, (_PROBE_MAX_BYTES + 1) - len(buf)))
            except BlockingIOError:
                continue
            except OSError:
                break
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > _PROBE_MAX_BYTES:
                overflow = True
                break

        if timed_out or overflow:
            _kill_process_group(proc.pid)
            with contextlib.suppress(subprocess.TimeoutExpired, OSError):
                proc.wait(timeout=1.0)
            if overflow:
                return False, "ROUTING FAIL: installed guard rule probe output exceeded limit"
            return False, "ROUTING FAIL: installed guard rule probe timed out"

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            _kill_process_group(proc.pid)
            with contextlib.suppress(subprocess.TimeoutExpired, OSError):
                proc.wait(timeout=1.0)
            return False, "ROUTING FAIL: installed guard rule probe timed out"
        try:
            proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            _kill_process_group(proc.pid)
            with contextlib.suppress(subprocess.TimeoutExpired, OSError):
                proc.wait(timeout=1.0)
            return False, "ROUTING FAIL: installed guard rule probe timed out"
    finally:
        selector.close()
        with contextlib.suppress(OSError):
            proc.stdout.close()
        _kill_process_group(proc.pid)
        with contextlib.suppress(subprocess.TimeoutExpired, OSError):
            proc.wait(timeout=0.5)

    if proc.returncode != 0:
        return False, "ROUTING FAIL: installed guard rule probe failed"
    try:
        rules = bytes(buf).decode("utf-8").splitlines()
    except UnicodeDecodeError:
        return False, "ROUTING FAIL: installed guard rule probe returned invalid UTF-8"
    for rule in REQUIRED_RULES:
        if rule not in rules:
            return False, f"ROUTING FAIL: installed guard lacks rule {rule}"
    return True, ""


def _launcher_for_guard(plain: str) -> list[str]:
    words = shlex.split(plain)
    return words[:3] if words[:3] == ["python3", "-m", "safo.guard"] else words[:1]


def _executable_exists(command: str, env: Mapping[str, str] | None = None) -> bool:
    return _verify_trusted_executable(command, env=env) is not None


def _check_antigravity_hooks(path: Path, env: Mapping[str, str] | None = None) -> tuple[bool, str]:
    try:
        doc = _read_hook_json_trusted(path)
    except FileNotFoundError:
        return True, ""
    if not isinstance(doc, dict):
        return False, "ROUTING FAIL: installed Antigravity guard hook is invalid"
    verified_guards = 0
    for ns_hooks in doc.values():
        if not isinstance(ns_hooks, dict):
            return False, "ROUTING FAIL: installed Antigravity guard hook is invalid"
        groups = ns_hooks.get("PreToolUse")
        if groups is None:
            continue
        if not isinstance(groups, list):
            return False, "ROUTING FAIL: installed Antigravity guard hook is invalid"
        for group in groups:
            if not isinstance(group, dict):
                return False, "ROUTING FAIL: installed Antigravity guard hook is invalid"
            entries = group.get("hooks")
            if entries is None:
                continue
            if not isinstance(entries, list):
                return False, "ROUTING FAIL: installed Antigravity guard hook is invalid"
            matcher = group.get("matcher", "")
            for entry in entries:
                if not isinstance(entry, dict):
                    return False, "ROUTING FAIL: installed Antigravity guard hook is invalid"
                command = entry.get("command")
                if not isinstance(command, str) or not command.strip():
                    continue
                words = shlex.split(command)
                if not words:
                    continue
                if Path(words[0]).name == "safo-agy-hook":
                    if entry.get("type") != "command" or "--" not in words:
                        return False, "ROUTING FAIL: installed Antigravity guard hook is invalid"
                    if not _executable_exists(words[0], env=env):
                        return False, "ROUTING FAIL: installed Antigravity hook shim unavailable or untrusted"
                    try:
                        options = agyhook.parse_argv(words[1:])
                    except (ConfigError, ValueError, SystemExit):
                        return False, "ROUTING FAIL: installed Antigravity guard hook is invalid"
                    if options.event != "pre-tool" or not options.guard_argv:
                        return False, "ROUTING FAIL: installed Antigravity guard hook is invalid"
                    inner = shlex.join(options.guard_argv)
                    form = hooks.guard_form(inner)
                    if form is not None:
                        if matcher not in _ANTIGRAVITY_GUARD_MATCHERS:
                            return False, "ROUTING FAIL: installed Antigravity guard hook is invalid"
                        if form != "new":
                            return False, "ROUTING FAIL: installed legacy guard cannot report rules"
                        ok, msg = _probe_guard_launcher(_launcher_for_guard(inner), env=env)
                        if not ok:
                            return False, msg
                        verified_guards += 1
                    elif Path(options.guard_argv[0]).name == "safo-pool-guard" and not _executable_exists(
                        options.guard_argv[0], env=env
                    ):
                        return False, "ROUTING FAIL: installed pool-guard executable unavailable or untrusted"
                else:
                    form = hooks.guard_form(command)
                    if form is None:
                        continue
                    if entry.get("type") != "command" or matcher not in _ANTIGRAVITY_GUARD_MATCHERS:
                        return False, "ROUTING FAIL: installed Antigravity guard hook is invalid"
                    if form != "new":
                        return False, "ROUTING FAIL: installed legacy guard cannot report rules"
                    plain = hooks.unwrap_guarded(command) or command
                    ok, msg = _probe_guard_launcher(_launcher_for_guard(plain), env=env)
                    if not ok:
                        return False, msg
                    verified_guards += 1
    if verified_guards == 0:
        return False, "ROUTING FAIL: installed Antigravity hooks config has no recognized guard"
    return True, ""


def _check_codex_hooks(path: Path, env: Mapping[str, str] | None = None) -> tuple[bool, str]:
    try:
        doc = _read_hook_json_trusted(path)
    except FileNotFoundError:
        return True, ""
    if not isinstance(doc, dict):
        return False, "ROUTING FAIL: installed Codex guard hook is invalid"
    hooks_block = doc.get("hooks", doc)
    if not isinstance(hooks_block, dict):
        return False, "ROUTING FAIL: installed Codex guard hook is invalid"
    groups = hooks_block.get("PreToolUse")
    if groups is None:
        return True, ""  # Codex hooks.json may wire only SessionStart/SessionEnd with no PreToolUse block
    if not isinstance(groups, list):
        return False, "ROUTING FAIL: installed Codex guard hook is invalid"
    verified_guards = 0
    for group in groups:
        if not isinstance(group, dict):
            return False, "ROUTING FAIL: installed Codex guard hook is invalid"
        entries = group.get("hooks")
        if entries is None:
            continue
        if not isinstance(entries, list):
            return False, "ROUTING FAIL: installed Codex guard hook is invalid"
        matcher = group.get("matcher")
        for entry in entries:
            if not isinstance(entry, dict):
                return False, "ROUTING FAIL: installed Codex guard hook is invalid"
            command = entry.get("command")
            if not isinstance(command, str):
                continue
            form = hooks.guard_form(command)
            if form is None:
                continue
            if entry.get("type") != "command":
                return False, "ROUTING FAIL: installed Codex guard hook is invalid"
            if not isinstance(matcher, str) or matcher not in _CODEX_GUARD_MATCHERS:
                return False, "ROUTING FAIL: installed Codex guard hook has invalid matcher"
            if form != "new":
                return False, "ROUTING FAIL: installed legacy guard cannot report rules"
            plain = hooks.unwrap_guarded(command) or command
            ok, msg = _probe_guard_launcher(_launcher_for_guard(plain), env=env)
            if not ok:
                return False, msg
            verified_guards += 1
    if verified_guards == 0:
        return False, "ROUTING FAIL: installed Codex hooks config has no recognized guard"
    return True, ""


def _check_claude_settings(path: Path, env: Mapping[str, str] | None = None) -> tuple[bool, str]:
    try:
        settings = _read_hook_json_trusted(path)
    except FileNotFoundError:
        return True, ""  # no Claude settings at all: not required
    if not isinstance(settings, dict):
        return False, "ROUTING FAIL: installed guard hook is invalid"
    hooks_block = settings.get("hooks", {})
    if not isinstance(hooks_block, dict):
        return False, "ROUTING FAIL: installed guard hook is invalid"
    groups = hooks_block.get("PreToolUse")
    if groups is None:
        return True, ""
    forms, problems = hooks.guard_forms(settings)
    if problems:
        return False, "ROUTING FAIL: installed guard hook is invalid"
    if not forms:
        return True, ""
    commands = [
        entry["command"]
        for group in groups
        for entry in group["hooks"]
        if entry.get("type") == "command" and hooks.guard_form(entry.get("command", ""))
    ]
    if not commands:
        return False, "ROUTING FAIL: installed guard hook not found"
    for command in commands:
        plain = hooks.unwrap_guarded(command) or command
        if hooks.guard_form(command) != "new":
            return False, "ROUTING FAIL: installed legacy guard cannot report rules"
        ok, msg = _probe_guard_launcher(_launcher_for_guard(plain), env=env)
        if not ok:
            return False, msg
    return True, ""


def installed_rules() -> tuple[bool, str]:
    """Probe active Antigravity, Codex, and fallback legacy Claude guards without executing a shell."""
    try:
        agy_target = next((p for p in antigravity_hooks_paths() if os.path.lexists(p)), None)
        if agy_target is not None:
            ok, message = _check_antigravity_hooks(agy_target)
            if not ok:
                return False, message

        codex_target = codex_hooks_path()
        if os.path.lexists(codex_target):
            ok, message = _check_codex_hooks(codex_target)
            if not ok:
                return False, message

        # Only inspect retired ~/.claude/settings.json when no active Antigravity hook config is installed.
        if agy_target is None:
            claude_target = settings_path()
            if os.path.lexists(claude_target):
                ok, message = _check_claude_settings(claude_target)
                if not ok:
                    return False, message

        return True, ""
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        return False, "ROUTING FAIL: installed guard hook or executable unavailable"


def _open_trusted_dir_nofollow(path: Path) -> int:
    """Open an absolute directory path component-by-component with O_NOFOLLOW and verify trusted ancestors."""
    raw = os.fspath(path)
    if not raw or "\x00" in raw or not os.path.isabs(raw):
        raise _HookTrustError("untrusted path")
    parts = Path(raw).parts
    if not parts or any(part in ("", ".", "..") for part in parts[1:]):
        raise _HookTrustError("untrusted path")
    dir_fd = -1
    try:
        try:
            dir_fd = os.open(parts[0], _O_DIR)
            trust._check_directory(dir_fd, allow_private_group=True)
            for part in parts[1:]:
                nxt = os.open(part, _O_DIR, dir_fd=dir_fd)
                os.close(dir_fd)
                dir_fd = nxt
                trust._check_directory(dir_fd, allow_private_group=True)
            return dir_fd
        except FileNotFoundError:
            raise
        except (ConfigError, OSError):
            raise _HookTrustError("untrusted path") from None
    except BaseException:
        if dir_fd != -1:
            with contextlib.suppress(OSError):
                os.close(dir_fd)
        raise


def _read_codex_rollout_readonly(env: Mapping[str, str], now: float) -> multipool.PoolReading:
    """Strictly read-only bounded Codex rollout reader (never writes highwater/state files)."""
    base = multipool.default_codex_home(env)
    home_fd = -1
    sessions_fd = -1
    try:
        try:
            home_fd = _open_trusted_dir_nofollow(base)
        except FileNotFoundError:
            return multipool._unknown_reading("codex-general", "codex", "no-cache")
        except _HookTrustError:
            return multipool._unknown_reading("codex-general", "codex", "untrusted-path")
        home_st = os.fstat(home_fd)
        if home_st.st_uid != multipool._euid() or (home_st.st_mode & _GROUP_OR_OTHER_WRITE):
            return multipool._unknown_reading("codex-general", "codex", "untrusted-path")

        try:
            sessions_fd = os.open("sessions", multipool._DIR_FLAGS, dir_fd=home_fd)
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                return multipool._unknown_reading("codex-general", "codex", "no-cache")
            if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.EACCES, errno.EPERM):
                return multipool._unknown_reading("codex-general", "codex", "untrusted-path")
            return multipool._unknown_reading("codex-general", "codex", "unreadable")
        sess_st = os.fstat(sessions_fd)
        if sess_st.st_uid != multipool._euid() or (sess_st.st_mode & _GROUP_OR_OTHER_WRITE):
            return multipool._unknown_reading("codex-general", "codex", "untrusted-path")

        candidates, saw_untrusted = multipool._walk_newest_rollouts(sessions_fd)
        if not candidates:
            why = "untrusted-path" if saw_untrusted else "no-cache"
            return multipool._unknown_reading("codex-general", "codex", why)

        last_reason = "no-weekly-row"
        for rel, name in candidates:
            dir_fd = multipool._open_dir_chain(sessions_fd, rel)
            if dir_fd is None:
                saw_untrusted = True
                continue
            try:
                tail, partial_first = multipool._read_rollout_tail_fd(dir_fd, name)
            except multipool._FileReadError as err:
                last_reason = err.reason
                continue
            finally:
                multipool._close_fd(dir_fd)
            try:
                parsed = multipool.parse_codex_rollout_tail(tail, now, partial_first=partial_first)
            finally:
                del tail
            if parsed is None:
                continue
            five_hour, weekly, stamp = parsed
            return multipool.evaluate_pool_reading(
                "codex-general",
                "codex",
                five_hour=five_hour,
                weekly=weekly,
                now=now,
                captured_at=stamp,
                state_dir=None,
            )
        return multipool._unknown_reading("codex-general", "codex", "untrusted-path" if saw_untrusted else last_reason)
    finally:
        if sessions_fd != -1:
            multipool._close_fd(sessions_fd)
        if home_fd != -1:
            multipool._close_fd(home_fd)


def _reading_to_window(reading: multipool.PoolReading, stale_seconds: int) -> dict[str, float] | None:
    if reading.mode not in pace.LADDER or reading.reason != "ok":
        return None
    if reading.age is not None and reading.age > stale_seconds:
        return None
    window: dict[str, float] = {}
    if reading.weekly is not None:
        window["weekly"] = reading.weekly.used_percent
    if reading.five_hour is not None:
        window["five_hour"] = reading.five_hour.used_percent
    return window or None


def read_active_pool_telemetry(
    cfg: poolguard.Config,
    now: float,
    home: str,
    env: Mapping[str, str] | None = None,
) -> tuple[dict[str, dict[str, float]], dict[str, str], bool, tuple[str, ...]]:
    """Read fresh local telemetry for active configured pools strictly read-only.

    Returns `(fresh_usage_by_pool, failure_reason_by_pool, saw_active_source, source_errors)`.
    """
    values = os.environ if env is None else env
    active_pools = tuple(p for p in cfg.worker_pools if p in poolguard.WORKER_POOLS and p not in cfg.disabled_pools)
    reasons: dict[str, str] = dict.fromkeys(active_pools, "no-cache")
    fresh: dict[str, dict[str, float]] = {}
    saw_active_source = False
    source_errors: list[str] = []

    # 1. FAFO snapshot (primary live source for Antigravity + Codex pools).
    snapshot_readings: poolguard._Readings = {}
    paths = (cfg.snapshot_path,) if cfg.snapshot_path else poolguard.default_snapshot_paths(home)
    for path in paths:
        try:
            raw, _ = poolguard._read_file(path, poolguard.SNAPSHOT_MAX_BYTES, private=False)
        except poolguard._Absent:
            continue
        except poolguard._Unsafe:
            saw_active_source = True
            source_errors.append("snapshot=untrusted-path")
            for pool in active_pools:
                reasons[pool] = "untrusted-path"
            break
        saw_active_source = True
        try:
            doc = bounded.loads(raw, poolguard.SNAPSHOT_MAX_BYTES)
        except (ValueError, UnicodeError, RecursionError):
            source_errors.append("snapshot=unreadable")
            for pool in active_pools:
                reasons[pool] = "unreadable"
            break
        poolguard._read_snapshot(doc, now, cfg.stale_seconds, snapshot_readings)
        quota = doc.get("quota", doc) if isinstance(doc, Mapping) else {}
        if isinstance(quota, Mapping):
            agy_section = quota.get("antigravity")
            codex_section = quota.get("codex")
            for pool in active_pools:
                if pool in snapshot_readings:
                    continue
                if (pool in (poolguard.POOL_GEMINI, poolguard.POOL_SONNET) and isinstance(agy_section, Mapping)) or (
                    pool == poolguard.POOL_CODEX and isinstance(codex_section, Mapping)
                ):
                    reasons[pool] = "stale"
        break

    for pool in active_pools:
        fields = snapshot_readings.get(pool)
        if not fields:
            continue
        window: dict[str, float] = {}
        for field_name in ("weekly", "five_hour"):
            if field_name in fields:
                window[field_name] = fields[field_name][0]
        if window:
            fresh[pool] = window
            reasons.pop(pool, None)

    cache_root = _cache_base(values) / "safo"

    # 2. Antigravity caches (strict 0600, read-only) for any missing Antigravity pool.
    agy_needed = [p for p in (poolguard.POOL_GEMINI, poolguard.POOL_SONNET) if p in active_pools and p not in fresh]
    if agy_needed:
        agy_cache = multipool.default_agy_cache_path(values)
        try:
            raw, mtime = multipool._read_strict_0600_file(agy_cache, limit=multipool.AGY_MAX_BYTES)
        except multipool._FileReadError as err:
            if err.reason != "no-cache":
                saw_active_source = True
                source_errors.append(f"antigravity-cache={err.reason}")
                for pool in agy_needed:
                    reasons[pool] = err.reason
        else:
            saw_active_source = True
            parsed_agy = multipool.parse_antigravity_usage(raw, now, file_mtime=mtime, state_dir=None)
            for pool in list(agy_needed):
                reading = parsed_agy.get(pool)
                if reading is None:
                    continue
                parsed_window = _reading_to_window(reading, cfg.stale_seconds)
                if parsed_window is not None:
                    fresh[pool] = parsed_window
                    reasons.pop(pool, None)
                    agy_needed.remove(pool)
                else:
                    reasons[pool] = reading.reason if reading.reason in _REASONS else "stale"

    if agy_needed:
        legacy_agy = cache_root / "agy-usage.json"
        try:
            raw, mtime = poolguard._read_file(str(legacy_agy), poolguard.CACHE_MAX_BYTES, private=True)
        except poolguard._Absent:
            pass
        except poolguard._Unsafe:
            saw_active_source = True
            source_errors.append("agy-cache=untrusted-path")
            for pool in agy_needed:
                reasons[pool] = "untrusted-path"
        else:
            saw_active_source = True
            try:
                doc = bounded.loads(raw, poolguard.CACHE_MAX_BYTES)
            except (ValueError, UnicodeError, RecursionError):
                source_errors.append("agy-cache=unreadable")
                for pool in agy_needed:
                    reasons[pool] = "unreadable"
            else:
                node = poolguard._agy_cache_node(doc)
                if node is not None:
                    parsed_legacy: poolguard._Readings = {}
                    poolguard._read_antigravity(node, now, cfg.stale_seconds, parsed_legacy, mtime)
                    for pool in agy_needed:
                        fields = parsed_legacy.get(pool)
                        if fields:
                            window = {f: fields[f][0] for f in ("weekly", "five_hour") if f in fields}
                            if window:
                                fresh[pool] = window
                                reasons.pop(pool, None)
                                continue
                        reasons[pool] = "stale"
                else:
                    source_errors.append("agy-cache=bad-schema")
                    for pool in agy_needed:
                        reasons[pool] = "bad-schema"

    # 3. Codex cache and bounded rollout tail (strictly read-only) if codex-general is still missing.
    if poolguard.POOL_CODEX in active_pools and poolguard.POOL_CODEX not in fresh:
        codex_cache = cache_root / "codex-usage.json"
        try:
            raw, _ = multipool._read_strict_0600_file(codex_cache, limit=multipool.AGY_MAX_BYTES)
        except multipool._FileReadError as err:
            if err.reason != "no-cache":
                saw_active_source = True
                source_errors.append(f"codex-cache={err.reason}")
                reasons[poolguard.POOL_CODEX] = err.reason
        else:
            saw_active_source = True
            try:
                doc = multipool._parse_strict_json(
                    raw, max_bytes=multipool.AGY_MAX_BYTES, max_depth=multipool.AGY_MAX_JSON_DEPTH
                )
            except multipool._StrictJsonError as err:
                source_errors.append(f"codex-cache={err.reason}")
                reasons[poolguard.POOL_CODEX] = err.reason
            else:
                reading = multipool._parse_windows_doc(
                    doc, now, pool=poolguard.POOL_CODEX, provider="codex", state_dir=None
                )
                codex_window = _reading_to_window(reading, cfg.stale_seconds)
                if codex_window is not None:
                    fresh[poolguard.POOL_CODEX] = codex_window
                    reasons.pop(poolguard.POOL_CODEX, None)
                else:
                    reasons[poolguard.POOL_CODEX] = reading.reason if reading.reason in _REASONS else "stale"

    if poolguard.POOL_CODEX in active_pools and poolguard.POOL_CODEX not in fresh:
        rollout_reading = _read_codex_rollout_readonly(values, now)
        if rollout_reading.reason != "no-cache":
            saw_active_source = True
        rollout_window = _reading_to_window(rollout_reading, cfg.stale_seconds)
        if rollout_window is not None:
            fresh[poolguard.POOL_CODEX] = rollout_window
            reasons.pop(poolguard.POOL_CODEX, None)
        elif rollout_reading.reason != "no-cache":
            why = rollout_reading.reason if rollout_reading.reason in _REASONS else "stale"
            if why in ("untrusted-path", "unreadable", "too-large"):
                source_errors.append(f"codex-rollout={why}")
            if reasons.get(poolguard.POOL_CODEX) == "no-cache":
                reasons[poolguard.POOL_CODEX] = why

    return fresh, reasons, saw_active_source, tuple(source_errors)


def _format_pool_summary(pool: str, window: Mapping[str, float]) -> str:
    parts: list[str] = []
    if "weekly" in window and math.isfinite(window["weekly"]):
        parts.append(f"wk={window['weekly']:.0f}%")
    if "five_hour" in window and math.isfinite(window["five_hour"]):
        parts.append(f"5h={window['five_hour']:.0f}%")
    return f"{pool}({','.join(parts)})" if parts else pool


def active_pools_status(
    active_pools: Sequence[str],
    fresh: Mapping[str, Mapping[str, float]],
    reasons: Mapping[str, str],
    rules: tuple[str, ...],
    *,
    source_errors: Sequence[str] = (),
) -> tuple[bool, str]:
    """Evaluate active configured pool telemetry and required guard rules."""
    for rule in REQUIRED_RULES:
        if rule not in rules:
            return False, f"ROUTING FAIL: installed guard lacks rule {rule}"
    if not active_pools:
        return False, "ROUTING FAIL: no active configured pools"
    if source_errors:
        return False, f"ROUTING FAIL: active telemetry source error ({', '.join(source_errors)}); routing as hot"
    hard_failures = [
        f"{p}={reasons[p]}" for p in active_pools if p not in fresh and reasons.get(p) in _HARD_POOL_FAILURES
    ]
    if hard_failures:
        return False, f"ROUTING FAIL: active pool telemetry degraded ({', '.join(hard_failures)}); routing as hot"
    healthy = [p for p in active_pools if p in fresh]
    if healthy:
        summary = ",".join(_format_pool_summary(p, fresh[p]) for p in healthy)
        return True, f"Routing: PASS pools={summary}"
    detail = ", ".join(f"{p}={reasons.get(p, 'no-cache')}" for p in active_pools)
    return False, f"ROUTING FAIL: active pool telemetry unavailable ({detail}); routing as hot"


def current_routing_status() -> tuple[bool, str]:
    ok, message = installed_rules()
    if not ok:
        return False, message
    for rule in REQUIRED_RULES:
        if rule not in hooks.RULES:
            return False, f"ROUTING FAIL: installed guard lacks rule {rule}"

    env = os.environ
    home = str(_home_path(env))
    now = time.time()
    cfg_path = f"{home}/.config/safo/pool-guard.json"
    explicit_pool_cfg = os.path.lexists(cfg_path)
    try:
        cfg = poolguard.load_config(cfg_path)
    except poolguard.ConfigError as err:
        return False, f"ROUTING FAIL: pool-guard config invalid ({err})"

    active_pools = tuple(p for p in cfg.worker_pools if p in poolguard.WORKER_POOLS and p not in cfg.disabled_pools)
    fresh, reasons, saw_active_source, source_errors = read_active_pool_telemetry(cfg, now, home, env)
    if source_errors or fresh:
        return active_pools_status(active_pools, fresh, reasons, hooks.RULES, source_errors=source_errors)

    # Fallback to legacy Claude pace decision ONLY when no active pool telemetry source exists on disk,
    # claude-code has not been disabled, and no explicit pool-guard.json excluded claude-code.
    legacy_allowed = (
        not saw_active_source
        and poolguard.POOL_CLAUDE not in cfg.disabled_pools
        and (not explicit_pool_cfg or poolguard.POOL_CLAUDE in cfg.worker_pools)
    )
    if legacy_allowed:
        decision = pace.current_decision(read_only=True)
        if (
            decision is not None
            and decision.mode in pace.LADDER
            and (decision.age is None or decision.age <= pace.STALE_SECONDS)
        ):
            return routing_status(decision, hooks.RULES, now)

    return active_pools_status(active_pools, fresh, reasons, hooks.RULES, source_errors=source_errors)
