# SPDX-License-Identifier: Apache-2.0
"""Pure checks for routing Claude dispatches according to the current pace."""

from __future__ import annotations

import re

from safo import pace
from safo.cyber_tier import CYBER_CLASSES

APPROVAL_NOTE = (
    "the token is a speed bump against accidents, not proof of approval: text a prompt injected into the session can "
    "write it too"
)
PACE_ROUTE = "pace-route"
CLASS_LINE = re.compile(r"^[ \t]*class:[ \t]*([^\r\n]*?)[ \t]*$", re.MULTILINE | re.IGNORECASE)
OVERRIDE_LINE = re.compile(r"^[ \t]*route-override:[ \t]*([^\r\n]*?)[ \t]*$", re.MULTILINE | re.IGNORECASE)
MISSING_TEXT = (
    "pace-route: a Claude agent dispatch needs a line of its own class: <task class>; valid classes: "
    + ", ".join(sorted(set(pace._ROUTES) | CYBER_CLASSES))
)
CONFLICTING_TEXT = (
    "pace-route: conflicting class markers in brief (class: and task-class: must agree on one valid class)"
)
OVERSIZE_TEXT = "pace-route: brief exceeds class marker size limit"


# Declared subagent types constrain plausible classes; unlisted types require an override.
_NON_SECURITY = frozenset(pace._ROUTES) - {"web-read", "live-host", "implementer-network"}
_DESIGN = frozenset({"design-judgment", "text-local"})
_WEB = _DESIGN | {"web-read"}
_IMPLEMENTATION = frozenset({"implementer-specified", "implementer-security", "mechanical"})
_LIVE_IMPLEMENTATION = _IMPLEMENTATION | {"live-host", "implementer-network"}
ALLOWED_CLASSES_BY_TYPE: dict[str, frozenset[str]] = {
    "implementer": _LIVE_IMPLEMENTATION,
    "transcriber": _IMPLEMENTATION,
    "generalist": _LIVE_IMPLEMENTATION | frozenset({"text-local", "public-copy"}),
    "reviewer": frozenset({"second-review"}),
    "adversarial-reviewer": frozenset({"second-review"}) | CYBER_CLASSES,
    "analyst": _DESIGN,
    "assessor": _DESIGN,
    "planner": _DESIGN,
    "researcher": _WEB,
    "explore": _DESIGN,
    "plan": _DESIGN,
    "web-fetch": _WEB,
    "claude-code-guide": _WEB,
    "cloud-engineer": _LIVE_IMPLEMENTATION | frozenset({"design-judgment"}),
    "devops-engineer": _LIVE_IMPLEMENTATION | frozenset({"design-judgment"}),
    "general-purpose": _NON_SECURITY,
    "statusline-setup": _NON_SECURITY,
    # Real agent types of this harness that the table must know, or the unlisted-type rule would flag them.
    "claude": _NON_SECURITY,
    "codex:codex-rescue": _IMPLEMENTATION | frozenset({"second-review", "text-local"}),
    "ollama:ollama-rescue": _IMPLEMENTATION | frozenset({"second-review", "text-local"}),
    "impeccable:impeccable-asset-producer": _IMPLEMENTATION | frozenset({"design-judgment", "public-copy"}),
    "impeccable:impeccable-documenter": _IMPLEMENTATION | frozenset({"design-judgment", "public-copy"}),
    "impeccable:impeccable-finish-reviewer": frozenset({"second-review", "design-judgment"}),
    "impeccable:impeccable-manual-edit-applier": _IMPLEMENTATION,
    # A fork inherits the lead's capabilities, so it is no more privileged than general-purpose.
    # Its model is covered separately when missing or unknown.
    "fork": _NON_SECURITY,
}


def _outside_fences(prompt: str) -> str:
    lines = []
    fenced = False
    for line in prompt.splitlines():
        if line.lstrip().startswith("```"):
            fenced = not fenced
            lines.append("")
        else:
            lines.append("" if fenced else line)
    return "\n".join(lines)


def parse_class(prompt: str) -> str | None:
    """Return the validated class from `class:` or `task-class:`, or None on missing/invalid/conflict."""
    try:
        return pace.parse_class_marker(prompt)
    except pace.ClassMarkerError:
        return None


def parse_override(prompt: str) -> str | None:
    """Return the first sufficiently substantial override outside fenced blocks."""
    match = OVERRIDE_LINE.search(_outside_fences(prompt))
    if not match:
        return None
    reason = match.group(1).strip()
    return reason if len(reason) >= 12 and sum(char.isalnum() for char in reason) >= 8 else None


override_reason = parse_override


def route_findings(
    prompt: str,
    claude_dispatch: bool,
    mode: str,
    approved: bool = False,
    subagent_type: str | None = None,
    extra_types: frozenset[str] = frozenset(),
) -> list[tuple[str, str]]:
    """Check a Claude dispatch without including unvalidated prompt content in findings.

    `extra_types` are subagent types the operator named in agents.yaml (the research search types): known, and held to
    the general-purpose class set."""
    if not claude_dispatch:
        return []
    override = approved and parse_override(prompt) is not None
    known = subagent_type is None or subagent_type in ALLOWED_CLASSES_BY_TYPE or subagent_type in extra_types
    if not known and not override:
        return [
            (
                PACE_ROUTE,
                "pace-route: subagent type unlisted is not in the routing table; known types: "
                + ", ".join(sorted(ALLOWED_CLASSES_BY_TYPE))
                + "; an approved override needs the owner's approval token plus a reason; "
                + APPROVAL_NOTE
                + ".",
            )
        ]
    try:
        cls = pace.parse_class_marker(prompt)
    except pace.ClassMarkerError as err:
        msg = str(err)
        if "conflicting" in msg:
            return [(PACE_ROUTE, CONFLICTING_TEXT)]
        if "size limit" in msg:
            return [(PACE_ROUTE, OVERSIZE_TEXT)]
        return [(PACE_ROUTE, MISSING_TEXT)] if mode != "normal" else []
    if cls is None:
        return [(PACE_ROUTE, MISSING_TEXT)] if mode != "normal" else []
    allowed = ALLOWED_CLASSES_BY_TYPE.get(subagent_type or "", ALLOWED_CLASSES_BY_TYPE["general-purpose"])
    if subagent_type is not None and cls not in allowed and not override:  # no type given: no cross-check
        label = subagent_type if subagent_type in ALLOWED_CLASSES_BY_TYPE else "unlisted"
        hint = "for reading a web page use class: web-read; " if "web-read" in allowed else ""
        return [
            (
                PACE_ROUTE,
                f"pace-route: subagent type {label} may not declare class {cls}; allowed classes: "
                f"{', '.join(sorted(allowed))}; {hint}override needs the owner's approval token plus a reason; "
                f"{APPROVAL_NOTE}.",
            )
        ]
    letter = pace.route(cls, mode)
    if letter == "C" or override:
        return []
    commands = {
        "X": "safo-codex-run --class implementer --prompt-file FILE --worktree DIR",
        "L": 'llm-local --task LABEL "PROMPT" < /dev/null',
        "S": "run it yourself as a background command, no agent",
        "D": "~/.local/bin/ai-run bash SCRIPT (the Daybreak path)",
    }
    command = commands[letter]
    if letter == "X":
        codex_class = {"public-copy": "copy", "second-review": "review"}.get(cls, "implementer")
        command = f"safo-codex-run --class {codex_class} --prompt-file FILE --worktree DIR"
    safe_mode = mode if mode in pace.MODES else "unknown"
    text = (
        f"pace-route: class {cls} in mode {safe_mode} uses route {letter}: {command}; "
        "or use an own-line route-override: <reason> with a reason and the owner's approval token from "
        f"agents.yaml (hooks.approval_token); {APPROVAL_NOTE}."
    )
    return [(PACE_ROUTE, text)]
