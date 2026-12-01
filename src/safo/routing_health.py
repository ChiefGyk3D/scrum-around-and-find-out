# SPDX-License-Identifier: Apache-2.0
"""Read-only health check for the installed pace routing guard."""

import json
import math
import os
import shlex
import subprocess
import time
from pathlib import Path

from safo import hooks, pace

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
    )
)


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


def settings_path() -> Path:
    return Path(os.environ.get("HOME", str(Path.home()))) / ".claude" / "settings.json"


def installed_rules() -> tuple[bool, str]:
    """Probe every recognized installed guard without executing a shell."""
    try:
        try:
            settings = json.loads(settings_path().read_text(encoding="utf-8"))
        except FileNotFoundError:
            return True, ""  # no Claude settings at all: no guard is installed, so none can be stale
        groups = settings.get("hooks", {}).get("PreToolUse")
        if groups is None:
            return True, ""  # settings without a PreToolUse hook: nothing installed to be stale
        forms, problems = hooks.guard_forms(settings)
        if problems:
            return False, "ROUTING FAIL: installed guard hook is invalid"
        if not forms:
            return True, ""  # hooks present, none of them the guard: nothing installed to be stale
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
            words = shlex.split(plain)
            launcher = words[:3] if words[:3] == ["python3", "-m", "safo.guard"] else words[:1]
            result = subprocess.run(  # noqa: S603 - the recognized installed hook is the target of this check
                [*launcher, "--rules"],
                input="",
                capture_output=True,
                text=True,
                timeout=2,
                check=False,
            )
            if result.returncode != 0:
                return False, "ROUTING FAIL: installed guard rule probe failed"
            rules = result.stdout.splitlines()
            for rule in REQUIRED_RULES:
                if rule not in rules:
                    return False, f"ROUTING FAIL: installed guard lacks rule {rule}"
        return True, ""
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        return False, "ROUTING FAIL: installed guard hook or executable unavailable"


def current_routing_status() -> tuple[bool, str]:
    ok, message = installed_rules()
    if not ok:
        return False, message
    return routing_status(pace.current_decision(read_only=True), hooks.RULES, time.time())
