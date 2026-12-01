# SPDX-License-Identifier: Apache-2.0
"""Read-only health check for the installed pace routing guard."""

import math
import time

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


def current_routing_status() -> tuple[bool, str]:
    return routing_status(pace.current_decision(read_only=True), hooks.RULES, time.time())
