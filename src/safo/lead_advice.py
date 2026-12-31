# SPDX-License-Identifier: Apache-2.0
"""Advisory only. Never dispatch a model switch on behalf of the lead."""

import hashlib
import json
import math
import os
from collections.abc import Mapping

from safo import bounded, guardlog, multipool, router

_MEDIUM = "gemini-4-neon-medium"
_ORCHESTRATOR = "gemini-pro-orchestrator-neon"
_MODELS = {_ORCHESTRATOR, "gemini-helium-low", "gemini-helium-high"} | {
    f"gemini-4-{family}-{level}"
    for family in ("neon", "carbon", "helium", "hydrogen")
    for level in ("low", "medium", "high", "xhigh")
}


def advise_lead(
    session_id: str = "", task_class: str = "", *, model: str = "", env: Mapping[str, str] | None = None
) -> str:
    """Read a launcher or host attestation. A stale or incomplete signal means silence."""
    try:
        env = os.environ if env is None else env
        host = model.strip().lower()
        launcher = env.get("SAFO_MODEL", "").strip().lower()
        if host and launcher and host != launcher:
            return ""
        current = host or launcher
        if current not in _MODELS:
            return ""
        reading = multipool.read_antigravity_usage()["agy-gemini"]
        pace = reading.weekly_pace
        if not reading.available or pace is None or not math.isfinite(pace) or pace < 0:
            return ""
        config = router.settings()
        tier = router.route_task(task_class, config=config).tier if task_class else ""
        light = pace >= config["lead_pace"] or tier in router.TIERS[:2]
        target = config["lead_model"]
        if light:
            target = _MEDIUM
        elif tier == router.TIERS[3]:
            target = _ORCHESTRATOR
        if target == current or target not in _MODELS:
            return ""
        hint = f"Gemini weekly pace {pace:.2f}x{', ' + tier if tier else ''}. Consider /model {target}."
        session_id = session_id or env.get("SAFO_SESSION_ID", "")
        if not session_id:
            return hint
        folder = guardlog.state_dir(env)
        if folder is None:
            return ""
        key = hashlib.sha256(session_id.encode()).hexdigest()
        path = folder / "lead-advice.json"
        with guardlog.file_lock(folder / "lead-advice.lock", timeout=0.05):
            try:
                seen = bounded.loads(guardlog.bounded_read(path, 65536))
            except FileNotFoundError:
                seen = {}
            signature = [target, hashlib.sha256(task_class.encode()).hexdigest()]
            if not isinstance(seen, dict) or seen.pop(key, None) == signature:
                return ""
            seen[key] = signature
            guardlog.write_text(path, json.dumps(dict(list(seen.items())[-128:])))
        return hint
    except Exception:
        # Even unavailable settings, state storage or a broken reader must not block a session.
        return ""
