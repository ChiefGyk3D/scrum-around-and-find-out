# SPDX-License-Identifier: Apache-2.0
"""Pin already-passing class allowances independently of the cross-check implementation."""

from safo import pace, paceroute
from safo.cyber_tier import CYBER_CLASSES


def test_allowed_classes() -> None:
    implementation = frozenset({"implementer-specified", "implementer-security", "mechanical"})
    design = frozenset({"design-judgment", "text-local"})
    non_security = frozenset(pace._ROUTES) - {"web-read", "live-host", "implementer-network"}
    expected = {
        "implementer": implementation | {"live-host", "implementer-network"},
        "transcriber": implementation,
        "generalist": implementation | {"text-local", "public-copy", "live-host", "implementer-network"},
        "reviewer": frozenset({"second-review"}),
        "adversarial-reviewer": frozenset({"second-review"}) | CYBER_CLASSES,
        **dict.fromkeys(
            ("analyst", "assessor", "planner", "explore", "plan"),
            design,
        ),
        **dict.fromkeys(("researcher", "web-fetch", "claude-code-guide"), design | {"web-read"}),
        **dict.fromkeys(
            ("cloud-engineer", "devops-engineer"),
            implementation | {"design-judgment", "live-host", "implementer-network"},
        ),
        **dict.fromkeys(("general-purpose", "statusline-setup"), non_security),
        "fork": non_security,
        # Real agent types of this harness that the table must know (the unlisted-type rule would flag them otherwise).
        "claude": non_security,
        **dict.fromkeys(
            ("codex:codex-rescue", "ollama:ollama-rescue"), implementation | {"second-review", "text-local"}
        ),
        **dict.fromkeys(
            ("impeccable:impeccable-asset-producer", "impeccable:impeccable-documenter"),
            implementation | {"design-judgment", "public-copy"},
        ),
        "impeccable:impeccable-finish-reviewer": frozenset({"second-review", "design-judgment"}),
        "impeccable:impeccable-manual-edit-applier": implementation,
    }
    assert expected == paceroute.ALLOWED_CLASSES_BY_TYPE
