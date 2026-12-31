# SPDX-License-Identifier: Apache-2.0
"""Pure task scoring and shared third-party admission policy. Load settings once per dispatch."""

from __future__ import annotations

import math
import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from safo import cyber_tier, frameworks
from safo.schema import Reader

if TYPE_CHECKING:
    from safo.multipool import PoolReading

TIERS = ("T0_MECHANICAL", "T1_SMALL", "T2_STANDARD", "T3_COMPLEX")
_MECHANICAL = {"mechanical", "docs", "documentation", "rebase", "rebases", "thread", "threads", "sync"}
_COMPLEX = {"architecture", "multi-module", "multi-module-change"}
_FAILURES = {"high-findings", "repeated-test-failure", "failed-revert-proof"}


def parse_settings(r: Reader, raw: object) -> dict[str, Any]:
    """Only approved models, independently of what is present in agents.yaml."""
    # agyrun imports agentsfile, which imports this module.
    from safo.agyrun import HELIUM_MEDIUM, LEAD_MODELS, TIER_MODELS

    cfg = r.mapping(raw, "router", {"tiers", "third_party_weekly_pct", "max_concurrent_3p", "lead_model", "lead_pace"})
    tiers = r.mapping(cfg.get("tiers", {}), "router.tiers", set(TIERS))
    models = dict(zip(TIERS, TIER_MODELS, strict=True))
    options = ((TIER_MODELS[0], HELIUM_MEDIUM), TIER_MODELS[1:3], (TIER_MODELS[2], *LEAD_MODELS), LEAD_MODELS)
    for name, model in tiers.items():
        allowed = options[TIERS.index(name)]
        models[name] = r.choice_bounded(model, f"router.tiers.{name}", allowed)
    weekly = cfg.get("third_party_weekly_pct", 40)
    if isinstance(weekly, bool) or not isinstance(weekly, int | float) or not 0 <= weekly <= 100:
        raise r.fail("router.third_party_weekly_pct", "expected 0 to 100")
    pace = cfg.get("lead_pace", 1.0)
    if isinstance(pace, bool) or not isinstance(pace, int | float) or not 0 < pace <= 100:
        raise r.fail("router.lead_pace", "expected a positive pace ratio up to 100")
    return {
        "tiers": models,
        "third_party_weekly_pct": weekly,
        "max_concurrent_3p": r.integer(cfg.get("max_concurrent_3p", 2), "router.max_concurrent_3p", minimum=0),
        "lead_model": r.choice_bounded(cfg.get("lead_model", LEAD_MODELS[0]), "router.lead_model", LEAD_MODELS),
        "lead_pace": pace,
    }


def settings(home: str | Path | None = None) -> Mapping[str, Any]:
    """Read only trusted user configuration. Missing installations use the built-in policy."""
    from safo.agentsfile import load_agents_merged

    folder = (Path.home() if home is None else Path(home)) / ".config" / "safo"
    base, local = folder / "agents.yaml", folder / "agents.local.yaml"
    if not os.path.lexists(base) and not os.path.lexists(local):
        return parse_settings(Reader("agents.yaml"), {})
    return load_agents_merged(base, local).router


@dataclass(frozen=True)
class Route:
    tier: str
    model: str
    reason: str
    overflow: tuple[str, ...]
    escalated: bool
    pool: str
    effort: str


def sonnet_model(tier: str) -> str:
    if tier not in TIERS:
        raise ValueError("No third-party model for this tier")
    return "claude-sonnet-5-5-low" if tier == TIERS[0] else "claude-sonnet-5-5-medium"


def security_class(task: str) -> bool:
    name = task.strip().lower().replace("_", "-")
    return name in cyber_tier.CYBER_CLASSES or name in {
        "cyber",
        "cyber-security",
        "security-reviewer",
        "adversarial-reviewer",
    }


def route_task(
    task_class: str,
    effort: str = "",
    labels: Sequence[str] = (),
    file_count: int = 0,
    diff_lines: int = 0,
    target_paths: Sequence[str] = (),
    round_number: int = 1,
    escalation_proof: str = "",
    *,
    config: Mapping[str, Any] | None = None,
) -> Route:
    """Score trusted task metadata. Never derive proof from a prompt, issue label or filename."""
    task = task_class.strip().lower().replace("_", "-")
    size = effort.strip().upper()
    if security_class(task):
        return Route(
            "CYBER_SECURITY",
            cyber_tier.CYBER_MODEL,
            "security class",
            (),
            False,
            "codex",
            size if size in ("XS", "S", "M", "L", "XL") else "M",
        )
    tags = {s.strip().lower().replace("_", "-") for s in labels}
    tags.add(task)
    files = max(file_count, len(target_paths))
    if tags & _COMPLEX or size in ("L", "XL") or files >= 10 or diff_lines >= 500:
        score, reason = 3, "complex scope"
    elif size == "M" or files >= 4 or diff_lines >= 100:
        score, reason = 2, "standard scope"
    elif tags & _MECHANICAL:
        score, reason = 0, "mechanical task"
    elif size in ("XS", "S") or tags & {"review-wrapper", "small"}:
        score, reason = 1, "small task"
    else:
        score, reason = 2, "unspecified scope"
    if size not in ("XS", "S", "M", "L", "XL"):
        size = ("XS", "S", "M", "L")[score]
    if target_paths and frameworks.required_frameworks(target_paths) != ("CIA",):
        score = max(2, min(3, score + 1))
        reason += ", security-sensitive path"
    escalated = score < 3 and (
        escalation_proof == "owner-override" or (round_number >= 2 and escalation_proof in _FAILURES)
    )
    if escalated:
        score += 1
        reason += ", " + escalation_proof
    tier = TIERS[score]
    from safo.agyrun import TIER_MODELS

    model = TIER_MODELS[score] if config is None else parse_settings(Reader("agents.yaml"), config)["tiers"][tier]
    overflow = ("codex:implementer", "kimi:leased", sonnet_model(tier))
    return Route(tier, model, reason, overflow, escalated, "gemini", size)


def third_party_denial(reading: PoolReading, active: int, config: Mapping[str, Any]) -> str:
    """Damp weekly pace with a one-day floor, matching the Antigravity load balancer."""
    if not reading.available or reading.mode in ("unknown", "lockdown") or reading.weekly is None:
        return "3p quota unavailable or locked"
    used = reading.weekly.used_percent
    if not 0 <= used <= 100 or used >= config.get("third_party_weekly_pct", 40):
        return "3p weekly limit"
    elapsed = reading.weekly_elapsed
    if elapsed is None:
        pace = reading.weekly_pace
    elif not 0 <= elapsed <= 100:
        return "3p weekly elapsed unavailable"
    else:
        pace = used / max(elapsed, 100 / 7)
    if pace is None or not math.isfinite(pace) or not 0 <= pace < 1:
        return "3p weekly pace unavailable or at limit"
    limit = config.get("max_concurrent_3p", 2)
    if active < 0 or active >= (min(1, limit) if used >= 25 else limit):
        return "3p concurrency limit"
    return ""
