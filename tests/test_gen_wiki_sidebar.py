# SPDX-License-Identifier: Apache-2.0
"""docs/_sidebar.md groups the wiki sidebar; without it the old flat list is unchanged (#740)."""

from __future__ import annotations

import importlib.util
import re
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
SHA = "0123456789abcdef0123456789abcdef01234567"
GROUPS = ("Start", "Board", "Routing and agents", "Hooks and guard", "Local and Gemini", "Ship", "Security", "Practice")

spec = importlib.util.spec_from_file_location("gen_wiki", ROOT / "scripts" / "gen_wiki.py")
assert spec and spec.loader
gw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gw)

PAGES = {"home.md": "# Home\n", "zed.md": "# Zed\n", "alpha.md": "# Alpha\n", "beta.md": "# Beta\n"}
SIDEBAR = (
    "<!-- note -->\n\n## First\n\n- [Home](home.md)\n- [The Zed page](zed.md)\n\n## Second\n\n- [Alpha](alpha.md)\n"
)


def make(tmp_path: Path, sidebar: str | None) -> dict[str, str]:
    docs = tmp_path / "repo" / "docs"
    docs.mkdir(parents=True)
    for name, text in {**PAGES, **({"_sidebar.md": sidebar} if sidebar is not None else {})}.items():
        (docs / name).write_text(text, encoding="utf-8")
    out = tmp_path / "repo" / "wiki-out"
    gw.generate(tmp_path / "repo", out, SHA)
    return {p.name: p.read_text(encoding="utf-8") for p in sorted(out.iterdir())}


def test_the_sidebar_source_groups_the_pages_and_is_not_a_page(tmp_path: Path) -> None:
    got = make(tmp_path, SIDEBAR)
    assert set(got) == {"Home.md", "Zed.md", "Alpha.md", "Beta.md", "_Sidebar.md"}
    side = got["_Sidebar.md"]
    assert side.index("**First**") < side.index("[Home](Home)") < side.index("[The Zed page](Zed)")
    assert side.index("**Second**") < side.index("[Alpha](Alpha)")
    # a page the source forgot is not lost: it lands in a last group
    assert side.index("**More**") < side.index("[Beta](Beta)")


def test_without_the_source_the_flat_list_is_unchanged(tmp_path: Path) -> None:
    got = make(tmp_path, None)
    assert "**" not in got["_Sidebar.md"]
    assert re.findall(r"\]\((\S+)\)", got["_Sidebar.md"]) == ["Home", "Alpha", "Beta", "Zed"]


@pytest.mark.parametrize(
    "bad",
    [
        "## G\n\n- [x](missing.md)\n",
        "## G\n\n- [x](home.md)\n- [y](home.md)\n",
        "- [x](home.md)\n",
        "## G\n\n- [x](home.md#frag)\n",
        "## G\n\nsome prose\n",
        "## G\n\n- [x](https://example.com/a.md)\n",
        "## G\n\n- [x](_sidebar.md)\n",
    ],
)
def test_a_bad_sidebar_source_is_refused(tmp_path: Path, bad: str) -> None:
    with pytest.raises(gw.WikiError):
        make(tmp_path, bad)


def test_the_real_sidebar_has_the_eight_groups_and_lists_every_page_once() -> None:
    text = (ROOT / "docs" / "_sidebar.md").read_text(encoding="utf-8")
    assert re.findall(r"^## (.+)$", text, re.MULTILINE) == list(GROUPS)
    listed = re.findall(r"\]\(([^)]+)\)", text)
    pages = {p.name for p in (ROOT / "docs").glob("*.md")} - {"_sidebar.md"}
    assert len(listed) == len(set(listed)) and set(listed) == pages


def test_the_real_wiki_renders_with_the_groups(tmp_path: Path) -> None:
    shutil.copytree(ROOT / "docs", tmp_path / "docs")
    shutil.copytree(ROOT / "examples", tmp_path / "examples")
    out = tmp_path / "wiki-out"
    gw.generate(tmp_path, out, SHA)
    side = (out / "_Sidebar.md").read_text(encoding="utf-8")
    assert [m for m in re.findall(r"^\*\*(.+)\*\*$", side, re.MULTILINE)] == list(GROUPS)
    assert [p.name for p in out.iterdir() if p.name.lower() == "_sidebar.md"] == ["_Sidebar.md"]
