# SPDX-License-Identifier: Apache-2.0
"""Agent sandbox policy table (#666, epic #657): least privilege per role, for any agent tool.

The policy names roles and rules only, never a provider or a model. A tool adapter (today `safo.codexrun`, later a
tool allowlist for a subagent) maps its own classes to a role here and must not exceed the role's row. Widening a row
(network, secrets, a write for a reader, an agent doing external writes) needs the owner's decision and a change to this
table; `check` refuses any value that differs from the row. See docs/agent-sandbox-policy.md.
"""

from __future__ import annotations

import dataclasses
import re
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
    network_hosts: tuple[str, ...]  # hosts tools may reach from the sandbox; empty means no network at all
    network_https_only: bool  # any allowed host is reached over HTTPS only
    secrets: bool  # may credentials or secret values sit in the sandbox environment
    external_writer: str  # who performs push, comment, thread reply and merge
    untrusted_in_data_block: bool  # untrusted text only inside a delimited data block (D5 module)


# Owner decision 2026-11-29: implementers only, allowlisted hosts, easily configurable, GitHub as the starting example.
DEFAULT_IMPLEMENTER_HOSTS: tuple[str, ...] = ("github.com", "api.github.com")
MAX_HOSTS = 32
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def validate_hosts(raw: object) -> tuple[str, ...]:
    """Check an operator allowlist: a list of at most 32 plain DNS names. No scheme, port, path, user, wildcard, IP
    literal, single-label name or trailing dot; names are lower-cased and de-duplicated in order."""
    if not isinstance(raw, list) or len(raw) > MAX_HOSTS:
        raise PolicyError(f"the network host allowlist must be a list of at most {MAX_HOSTS} host names")
    out: list[str] = []
    for item in raw:
        host = item.lower() if isinstance(item, str) else ""
        labels = host.split(".")
        ok = (
            0 < len(host) <= 253
            and len(labels) >= 2
            and all(_LABEL.match(x) for x in labels)
            and not labels[-1].isdigit()  # rules out dotted-quad and numeric IP forms
            and not host.startswith("0x")
        )
        if not ok:
            raise PolicyError("the network host allowlist holds an entry that is not a plain host name")
        if host not in out:
            out.append(host)
    return tuple(out)


def _row(access: str, hosts: tuple[str, ...] = ()) -> RolePolicy:
    return RolePolicy(access, hosts, True, False, "lead", True)


POLICY: Mapping[str, RolePolicy] = {
    "reader": _row("read-only"),
    "reviewer": _row("read-only"),
    "implementer": _row("workspace-write", DEFAULT_IMPLEMENTER_HOSTS),
    "lead": _row("read-only"),  # the lead's own writes are external writes by the lead, not sandbox write access
}

# Adapter tables for the Codex command line (the only adapter today).
CODEX_CLASS_ROLE: Mapping[str, str] = {
    "copy": "reader",
    "web": "reader",
    "review": "reviewer",
    "security": "reviewer",
    # Reports about security work are security work (#721): same read-only role as the review itself.
    "security-report": "reviewer",
    "security-handoff": "reviewer",
    "security-remediation": "reviewer",
    "implementer": "implementer",
}
CODEX_SANDBOX: Mapping[str, str] = {"read-only": "read-only", "workspace-write": "workspace-write"}


def policy_for(role: str) -> RolePolicy:
    try:
        return POLICY[role]
    except KeyError:
        raise PolicyError(f"unknown agent role {role!r}; nothing was run") from None


def check(role: str, actual: RolePolicy) -> None:
    """Refuse `actual` unless it equals the role's row (an implementer may carry any validated allowlist)."""
    row = policy_for(role)
    if role == "implementer":  # the allowlist is operator configuration: any validated list, still HTTPS only
        validate_hosts(list(actual.network_hosts))
        row = dataclasses.replace(row, network_hosts=actual.network_hosts)
    if actual != row:
        raise PolicyError(f"role {role} is configured wider than or different from its policy row; nothing was run")


def codex_sandbox(cls: str) -> str:
    """The only sandbox string a Codex class may use; refuses an unknown class."""
    role = CODEX_CLASS_ROLE.get(cls)
    if role is None:
        raise PolicyError(f"unknown codex class {cls!r}; nothing was run")
    return CODEX_SANDBOX[policy_for(role).access]
