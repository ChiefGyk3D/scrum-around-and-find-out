# SPDX-License-Identifier: Apache-2.0
"""Read-only health check for active pool telemetry and installed routing guards (#1193)."""

from __future__ import annotations

import errno
import math
import os
import shlex
import shutil
import stat
import subprocess
import time
from collections.abc import Mapping, Sequence
from pathlib import Path

from safo import agyhook, bounded, hooks, multipool, pace, poolguard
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
_ANTIGRAVITY_GUARD_MATCHERS = frozenset((hooks.GUARD_MATCHER, *hooks.LEGACY_GUARD_MATCHERS, ".*"))
_SUBPROCESS_ENV_KEYS = ("PATH", "HOME", "LANG", "TMPDIR", "PYTHONPATH")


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


def _probe_guard_launcher(launcher: Sequence[str], env: Mapping[str, str] | None = None) -> tuple[bool, str]:
    result = subprocess.run(  # noqa: S603 - recognized installed guard launcher is the target of this check
        [*launcher, "--rules"],
        input="",
        capture_output=True,
        text=True,
        timeout=2,
        check=False,
        env=_probe_env(env),
    )
    if result.returncode != 0:
        return False, "ROUTING FAIL: installed guard rule probe failed"
    rules = result.stdout.splitlines()
    for rule in REQUIRED_RULES:
        if rule not in rules:
            return False, f"ROUTING FAIL: installed guard lacks rule {rule}"
    return True, ""


def _launcher_for_guard(plain: str) -> list[str]:
    words = shlex.split(plain)
    return words[:3] if words[:3] == ["python3", "-m", "safo.guard"] else words[:1]


def _executable_exists(command: str, env: Mapping[str, str] | None = None) -> bool:
    if not command or "\x00" in command:
        return False
    values = os.environ if env is None else env
    found = shutil.which(command, path=values.get("PATH", ""))
    if found is None:
        return False
    try:
        st = os.stat(found)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and bool(st.st_mode & 0o111)


def _check_antigravity_hooks(path: Path, env: Mapping[str, str] | None = None) -> tuple[bool, str]:
    try:
        doc = bounded.read_json(path)
    except FileNotFoundError:
        return True, ""
    if not isinstance(doc, dict):
        return False, "ROUTING FAIL: installed Antigravity guard hook is invalid"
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
                    elif Path(options.guard_argv[0]).name == "safo-pool-guard":
                        if not _executable_exists(options.guard_argv[0], env=env):
                            return False, "ROUTING FAIL: installed pool-guard executable unavailable"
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
    return True, ""


def _check_codex_hooks(path: Path, env: Mapping[str, str] | None = None) -> tuple[bool, str]:
    try:
        doc = bounded.read_json(path)
    except FileNotFoundError:
        return True, ""
    if not isinstance(doc, dict):
        return False, "ROUTING FAIL: installed Codex guard hook is invalid"
    hooks_block = doc.get("hooks", doc)
    if not isinstance(hooks_block, dict):
        return False, "ROUTING FAIL: installed Codex guard hook is invalid"
    groups = hooks_block.get("PreToolUse")
    if groups is None:
        return True, ""
    if not isinstance(groups, list):
        return False, "ROUTING FAIL: installed Codex guard hook is invalid"
    for group in groups:
        if not isinstance(group, dict):
            return False, "ROUTING FAIL: installed Codex guard hook is invalid"
        entries = group.get("hooks")
        if entries is None:
            continue
        if not isinstance(entries, list):
            return False, "ROUTING FAIL: installed Codex guard hook is invalid"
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
            if form != "new":
                return False, "ROUTING FAIL: installed legacy guard cannot report rules"
            plain = hooks.unwrap_guarded(command) or command
            ok, msg = _probe_guard_launcher(_launcher_for_guard(plain), env=env)
            if not ok:
                return False, msg
    return True, ""


def _check_claude_settings(path: Path, env: Mapping[str, str] | None = None) -> tuple[bool, str]:
    try:
        settings = bounded.read_json(path)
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
    """Probe active Antigravity, Codex, and optional legacy Claude guards without executing a shell."""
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

        claude_target = settings_path()
        if os.path.lexists(claude_target):
            ok, message = _check_claude_settings(claude_target)
            if not ok:
                return False, message

        return True, ""
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        return False, "ROUTING FAIL: installed guard hook or executable unavailable"


def _read_codex_rollout_readonly(env: Mapping[str, str], now: float) -> multipool.PoolReading:
    """Strictly read-only bounded Codex rollout reader (never writes highwater/state files)."""
    base = multipool.default_codex_home(env)
    home_fd = -1
    sessions_fd = -1
    try:
        try:
            resolved_home = base.resolve(strict=True)
            home_fd = os.open(os.fspath(resolved_home), multipool._DIR_FLAGS)
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                return multipool._unknown_reading("codex-general", "codex", "no-cache")
            return multipool._unknown_reading("codex-general", "codex", "untrusted-path")
        home_st = os.fstat(home_fd)
        if home_st.st_uid != multipool._euid() or (home_st.st_mode & stat.S_IWOTH):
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
        if sess_st.st_uid != multipool._euid() or (sess_st.st_mode & stat.S_IWOTH):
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
) -> tuple[dict[str, dict[str, float]], dict[str, str], bool]:
    """Read fresh local telemetry for active configured pools strictly read-only.

    Returns `(fresh_usage_by_pool, failure_reason_by_pool, saw_active_source)`.
    """
    values = os.environ if env is None else env
    active_pools = tuple(p for p in cfg.worker_pools if p in poolguard.WORKER_POOLS and p not in cfg.disabled_pools)
    reasons: dict[str, str] = dict.fromkeys(active_pools, "no-cache")
    fresh: dict[str, dict[str, float]] = {}
    saw_active_source = False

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
            for pool in active_pools:
                reasons[pool] = "untrusted-path"
            break
        saw_active_source = True
        try:
            doc = bounded.loads(raw, poolguard.SNAPSHOT_MAX_BYTES)
        except (ValueError, UnicodeError, RecursionError):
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
            for pool in agy_needed:
                reasons[pool] = "untrusted-path"
        else:
            saw_active_source = True
            try:
                doc = bounded.loads(raw, poolguard.CACHE_MAX_BYTES)
            except (ValueError, UnicodeError, RecursionError):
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
                reasons[poolguard.POOL_CODEX] = err.reason
        else:
            saw_active_source = True
            try:
                doc = multipool._parse_strict_json(
                    raw, max_bytes=multipool.AGY_MAX_BYTES, max_depth=multipool.AGY_MAX_JSON_DEPTH
                )
            except multipool._StrictJsonError as err:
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
        elif rollout_reading.reason != "no-cache" and reasons.get(poolguard.POOL_CODEX) == "no-cache":
            reasons[poolguard.POOL_CODEX] = rollout_reading.reason if rollout_reading.reason in _REASONS else "stale"

    return fresh, reasons, saw_active_source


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
) -> tuple[bool, str]:
    """Evaluate active configured pool telemetry and required guard rules."""
    for rule in REQUIRED_RULES:
        if rule not in rules:
            return False, f"ROUTING FAIL: installed guard lacks rule {rule}"
    if not active_pools:
        return False, "ROUTING FAIL: no active configured pools"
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
    try:
        cfg = poolguard.load_config(f"{home}/.config/safo/pool-guard.json")
    except poolguard.ConfigError as err:
        return False, f"ROUTING FAIL: pool-guard config invalid ({err})"

    active_pools = tuple(p for p in cfg.worker_pools if p in poolguard.WORKER_POOLS and p not in cfg.disabled_pools)
    fresh, reasons, saw_active_source = read_active_pool_telemetry(cfg, now, home, env)
    if fresh:
        return active_pools_status(active_pools, fresh, reasons, hooks.RULES)

    # Fallback to legacy Claude pace decision ONLY when no active pool telemetry source exists on disk
    # and claude-code has not been disabled (supports legacy Claude-only setups and isolated test fixtures).
    if not saw_active_source and poolguard.POOL_CLAUDE not in cfg.disabled_pools:
        decision = pace.current_decision(read_only=True)
        if (
            decision is not None
            and decision.mode in pace.LADDER
            and (decision.age is None or decision.age <= pace.STALE_SECONDS)
        ):
            return routing_status(decision, hooks.RULES, now)

    return active_pools_status(active_pools, fresh, reasons, hooks.RULES)
