# SPDX-License-Identifier: Apache-2.0
"""Every `safo` subcommand and every console script is named in the README or the docs (#740)."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from safo.modes import load_all

ROOT = Path(__file__).parent.parent


def entry_points() -> set[str]:
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    return set(data["project"]["scripts"])


def corpus() -> str:
    pages = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]
    return "\n".join(p.read_text(encoding="utf-8") for p in pages)


def missing_commands(names: set[str], text: str) -> set[str]:
    """Names with no mention as a whole word (a backticked `safo name`, or the script name itself)."""
    found = {name for name in names if re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", text)}
    return names - found


def test_every_console_script_is_documented() -> None:
    scripts = entry_points()
    assert {"safo-askpass", "safo", "safo-pace", "safo-wait-ci", "safo-codex-run", "safo-eval-canary"} <= scripts
    assert missing_commands(scripts, corpus()) == set()


def test_every_subcommand_is_documented() -> None:
    modes = set(load_all())
    assert {"ready", "doctor", "protection"} <= modes
    assert missing_commands(modes, corpus()) == set()


def test_the_check_bites() -> None:
    assert missing_commands({"safo-invented"}, corpus()) == {"safo-invented"}
    assert missing_commands({"safo-pace"}, "safo-pacer and xsafo-pace") == {"safo-pace"}
    assert missing_commands({"safo-pace"}, "run `safo-pace --json`") == set()


def test_wait_ci_is_never_called_a_subcommand() -> None:
    assert "wait-ci" not in set(load_all())
    assert "safo wait-ci" not in corpus()


def test_model_key_list_is_documented() -> None:
    assert "safo approve doctor" in corpus()
    assert "safo approve keys list" in corpus()
