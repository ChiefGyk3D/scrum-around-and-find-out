# SPDX-License-Identifier: Apache-2.0
"""The real guard and its parent test share an isolated pace cache."""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

from safo import pace


def test_pace_cache_is_private_and_inherited(_private_home: Path) -> None:
    cache = pace.default_cache_path()
    assert cache.is_relative_to(Path(os.environ["XDG_CACHE_HOME"]))
    assert cache.is_relative_to(_private_home)
    assert Path(os.environ["XDG_STATE_HOME"]).is_relative_to(_private_home)
    data, reason = pace.read_json_reason(cache)
    assert reason is None
    assert pace.decide(data, time.time())[0].mode == "normal"
    output = subprocess.check_output(
        [
            sys.executable,
            "-c",
            "import json, os; print(json.dumps([os.environ['XDG_CACHE_HOME'], os.environ['XDG_STATE_HOME']]))",
        ],
        text=True,
    )
    assert json.loads(output) == [os.environ["XDG_CACHE_HOME"], os.environ["XDG_STATE_HOME"]]
