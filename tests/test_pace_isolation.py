# SPDX-License-Identifier: Apache-2.0
"""Pace isolation leaves HOME and XDG untouched and can be disabled."""

import os
from pathlib import Path

import pytest

from safo import hooks, pace


def test_isolated_pace_leaves_home_empty(_private_home: Path) -> None:
    assert not any(_private_home.iterdir())
    assert not any(
        name in os.environ for name in ("XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME")
    )
    assert hooks._pace_mode() == "normal"
    assert pace.current_decision() == pace.Decision("normal", "ok")


@pytest.mark.real_pace
def test_real_pace_opt_out(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pace, "current_decision", lambda **kwargs: pace.Decision("lean", "ok"))
    assert hooks._pace_mode() == "lean"
