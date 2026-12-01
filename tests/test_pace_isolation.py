# SPDX-License-Identifier: Apache-2.0
"""Tests never read the real pace: a private normal-pace cache sits in the private HOME, XDG variables untouched."""

import os
import subprocess
import sys
import time
from pathlib import Path

from safo import pace


def test_pace_cache_is_private_and_in_the_private_home(_private_home: Path) -> None:
    cache = pace.default_cache_path()
    assert cache == _private_home / ".cache" / "safo" / "claude-usage.json"
    assert "XDG_CACHE_HOME" not in os.environ and "XDG_STATE_HOME" not in os.environ
    data, reason = pace.read_json_reason(cache)
    assert reason is None
    assert pace.decide(data, time.time())[0].mode == "normal"


def test_a_subprocess_sees_the_same_private_home(_private_home: Path) -> None:
    output = subprocess.check_output(
        [sys.executable, "-c", "import os; print(os.environ['HOME'])"],
        text=True,
    )
    assert output.strip() == str(_private_home)
