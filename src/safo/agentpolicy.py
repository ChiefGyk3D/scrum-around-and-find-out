# SPDX-License-Identifier: Apache-2.0
"""Agent sandbox policy table (#666, epic #657): least privilege per role, for any agent tool.

The policy names roles and rules only, never a provider or a model. A tool adapter (today `safo.codexrun`, later a
tool allowlist for a subagent) maps its own classes to a role here and must not exceed the role's row. Widening a row
(network, secrets, a write for a reader, an agent doing external writes) needs the owner's decision and a change to this
table; `check` refuses any value that differs from the row. See docs/agent-sandbox-policy.md.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from safo.errors import EXIT_UNKNOWN, SafoError

EXIT_REFUSED = EXIT_UNKNOWN  # 2: nothing ran


class PolicyError(SafoError):
    """A role is unknown or a configuration is wider than its policy row; nothing was run."""

    exit_code = EXIT_REFUSED


@dataclass(frozen=True)
class RolePolicy:
    access: str  # "read-only" or "workspace-write" (neutral names; adapters map them to a tool's own setting)
    network: bool  # may tools reach a network from inside the sandbox
    secrets: bool  # may credentials or secret values sit in the sandbox environment
    external_writer: str  # who performs push, comment, thread reply and merge
    untrusted_in_data_block: bool  # untrusted text only inside a delimited data block (D5 module)


def _row(access: str) -> RolePolicy:
    return RolePolicy(access, False, False, "lead", True)


POLICY: Mapping[str, RolePolicy] = {
    "reader": _row("read-only"),
    "reviewer": _row("read-only"),
    "implementer": _row("workspace-write"),
    "lead": _row("read-only"),  # the lead's own writes are external writes by the lead, not sandbox write access
}

# Adapter tables for the Codex command line (the only adapter today).
CODEX_CLASS_ROLE: Mapping[str, str] = {
    "copy": "reader",
    "review": "reviewer",
    "security": "reviewer",
    "implementer": "implementer",
}
CODEX_SANDBOX: Mapping[str, str] = {"read-only": "read-only", "workspace-write": "workspace-write"}


def policy_for(role: str) -> RolePolicy:
    try:
        return POLICY[role]
    except KeyError:
        raise PolicyError(f"unknown agent role {role!r}; nothing was run") from None


def check(role: str, actual: RolePolicy) -> None:
    """Refuse `actual` unless it equals the role's row exactly (any difference is a widening or unreviewed)."""
    if actual != policy_for(role):
        raise PolicyError(f"role {role} is configured wider than or different from its policy row; nothing was run")


def codex_sandbox(cls: str) -> str:
    """The only sandbox string a Codex class may use; refuses an unknown class."""
    role = CODEX_CLASS_ROLE.get(cls)
    if role is None:
        raise PolicyError(f"unknown codex class {cls!r}; nothing was run")
    return CODEX_SANDBOX[policy_for(role).access]
