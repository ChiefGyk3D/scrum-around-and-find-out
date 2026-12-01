# SPDX-License-Identifier: Apache-2.0
"""Pin already-passing class allowances independently of the cross-check implementation."""

from safo import pace, paceroute
from safo.cyber_tier import CYBER_CLASSES


def test_allowed_classes() -> None:
    implementation = frozenset({"implementer-specified", "mechanical"})
    design = frozenset({"design-judgment", "text-local"})
    non_security = frozenset(pace._ROUTES)
    expected = {
        **dict.fromkeys(("implementer", "transcriber"), implementation),
        "generalist": implementation | {"text-local", "public-copy"},
        "reviewer": frozenset({"second-review"}),
        "adversarial-reviewer": frozenset({"second-review"}) | CYBER_CLASSES,
        **dict.fromkeys(
            ("analyst", "assessor", "planner", "researcher", "explore", "plan", "web-fetch", "claude-code-guide"),
            design,
        ),
        **dict.fromkeys(("cloud-engineer", "devops-engineer"), implementation | {"design-judgment"}),
        **dict.fromkeys(("general-purpose", "statusline-setup"), non_security),
        "fork": non_security | CYBER_CLASSES,
    }
    assert expected == paceroute.ALLOWED_CLASSES_BY_TYPE
