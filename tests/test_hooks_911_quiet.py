# SPDX-License-Identifier: Apache-2.0
"""Bash outage reminders must not change unrelated calls on read failures."""

from __future__ import annotations

import json
from pathlib import Path

from hooksdata import hooks, read_log


def test_bash_missing_agents_is_silent(_private_home: Path, tmp_path: Path) -> None:
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "ls"}})
    assert hooks("guard", "--agents", str(tmp_path / "missing"), home=_private_home, stdin=payload) == (0, "", "")
    assert read_log(_private_home) == []
