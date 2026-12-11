# SPDX-License-Identifier: Apache-2.0
"""The golden corpus for the Gemini shell and brief rules (#1010): a fixture of commands and briefs, each with the
verdict the guard must give. Loading and judging live here so the CI test and the before and after table script
(scripts/gemini_corpus_table.py) use the same code.

The fixture keeps every protected word as a {PLACEHOLDER} so no whole protected word sits in the file; PLACEHOLDERS
below is the one place they are put back together."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

FIXTURE = Path(__file__).parent / "fixtures" / "gemini_corpus.json"
APPROVED = "id-0123456789ab"
PLACEHOLDERS = {
    "TOOL": "dop" + "pler",
    "CFG": "pr" + "d",
    "PAID": "prd" + "_paid",
    "PROJECT": "image" + "-gen",
    "KEY": "GEMINI" + "_API" + "_KEY",
    "HOST": "generative" + "language" + ".googleapis" + ".com",
    "BROKER": "safo" + ".broker" + ".client",
    "WRAP": "safo " + "gemini",
    "PUBLIC": "gemini-material: public",
}


def load() -> dict[str, Any]:
    """The fixture: {"min_entries": n, "entries": [{"id", "kind", "text", "expect", "why"}]}."""
    data: dict[str, Any] = json.loads(FIXTURE.read_text(encoding="utf-8"))
    return data


def expand(text: str) -> str:
    for key, value in PLACEHOLDERS.items():
        text = text.replace("{" + key + "}", value)
    return text


def verdict(kind: str, text: str) -> str:
    """ "deny" or "allow" for one entry, by the guard code importable as `safo` right now."""
    from safo import gemini, geminibrief

    text = expand(text)
    if kind == "shell":
        return "deny" if geminibrief.shell_command_class(text, None) is not None else "allow"
    if kind == "brief":
        found = geminibrief.findings(text, gemini.PaidOnlyThroughBroker(), (), None)
        return "deny" if found else "allow"
    raise ValueError(f"unknown corpus kind {kind!r}")


def verdicts() -> dict[str, str]:
    return {e["id"]: verdict(e["kind"], e["text"]) for e in load()["entries"]}
