# SPDX-License-Identifier: Apache-2.0
"""Client-neutral hook identity and action data. Launcher values are attestations only."""

import re
from dataclasses import dataclass
from typing import Literal

Client = Literal["claude-code", "codex-cli", "antigravity-cli", "unknown"]
Provider = Literal["anthropic", "openai", "google", "local", "unknown"]
Role = Literal["lead", "worker", "reviewer", "publisher", "unknown"]
Source = Literal["launcher", "host", "inferred", "none"]
Event = Literal["session_start", "pre_action", "stop"]
# "unknown" is an unclassified tool: controls take their strict path. "read_only" is only what an adapter allowlists.
# "model_switch" changes a running worker's model: no brief, but never read-only (the guards still see it).
# "coord" is bounded agent coordination (`send_message`, one-shot `schedule`): carries text for content screening,
# never treated as read-only; recipient/scheduled tool calls remain gated by PreToolUse `safo-agy-hook`.
Kind = Literal["shell", "file_write", "dispatch", "model_switch", "coord", "read_only", "unknown"]

RUN_ID = re.compile(r"[0-9a-f]{32}")
TASK_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
SESSION_ID = re.compile(r"[^\x00-\x1f]{1,256}")


@dataclass(frozen=True)
class Envelope:
    schema_version: int = 1
    client: Client = "unknown"
    provider: Provider = "unknown"
    model: str | None = None
    role: Role = "unknown"
    agent_type: str | None = None
    session_id: str | None = None
    run_id: str | None = None
    parent_run_id: str | None = None
    attempt: int | None = None
    task_id: str | None = None
    generation: int | None = None
    envelope_source: Source = "none"


def unknown_envelope() -> Envelope:
    return Envelope()


@dataclass(frozen=True)
class Action:
    event: Event | None = None
    kind: Kind = "unknown"
    command: str | None = None
    paths: tuple[str, ...] = ()
    dispatch_prompt: str | None = None
    dispatch_model: str | None = None
    dispatch_agent_type: str | None = None
    cwd: str | None = None
    last_message: str | None = None
    transcript_ref: str | None = None
    extra_models: tuple[str, ...] = ()
    coord_text: str | None = None


def string(value: object) -> str | None:
    return value if isinstance(value, str) else None


def validated(value: object, pattern: re.Pattern[str]) -> str | None:
    return value if isinstance(value, str) and pattern.fullmatch(value) else None


def model_name(value: object) -> str | None:
    return value if isinstance(value, str) and 0 < len(value) <= 128 else None


def positive_int(value: object) -> int | None:
    if not isinstance(value, str) or not value.isascii() or not value.isdecimal():
        return None
    try:
        number = int(value)
    except ValueError:  # Python's integer conversion digit limit
        return None
    return number if number >= 1 else None
