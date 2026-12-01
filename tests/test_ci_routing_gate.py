# SPDX-License-Identifier: Apache-2.0
"""Pin the routing self-test to the CI smoke gate: dropping it from the workflow fails this test."""

from pathlib import Path
from typing import Any

import yaml

WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/ci.yml"


def _smoke_command() -> str:
    data: Any = yaml.safe_load(WORKFLOW.read_text())
    assert isinstance(data, dict)
    command = data["jobs"]["ci"]["with"]["smoke-command"]
    assert isinstance(command, str)
    return command


def test_smoke_runs_routing_selftest() -> None:
    assert "safo routing-selftest" in _smoke_command()


def test_smoke_still_checks_the_version() -> None:
    assert "safo --version" in _smoke_command()
