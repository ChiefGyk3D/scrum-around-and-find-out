# SPDX-License-Identifier: Apache-2.0
"""The README status table is generated from docs/status.yml; a hand edit of either side fails here (#740)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest

from safo.errors import ConfigError
from safo.readme_status import BEGIN, END, MAX_FILE_BYTES, Status, load_status, parse_status, render_table, splice

ROOT = Path(__file__).parent.parent
GOOD = {"checked": "2026-11-29", "base": "047cee0", "rows": [{"piece": "`x`", "state": "Built"}]}


def script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("gen_readme_status", ROOT / "scripts" / "gen_readme_status.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def rows_of(status: Status) -> list[dict[str, str]]:
    return [{"piece": p, "state": s} for p, s in status.rows]


def test_the_readme_is_what_the_data_file_renders() -> None:
    status = load_status(ROOT / "docs" / "status.yml")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert len(status.rows) > 20
    assert splice(readme, status) == readme


def test_hardware_key_approval_is_in_the_status() -> None:
    status = load_status(ROOT / "docs" / "status.yml")
    rows = [(piece, state) for piece, state in status.rows if "Owner approval for gated model tiers" in piece]
    assert len(rows) == 1
    piece, state = rows[0]
    assert all(term in piece for term in ("security key (touch and PIN)", "or the token", "docs/key-approval.md"))
    assert "Built for #913" in state and "unreleased (after v0.2.0)" in state


def test_the_check_bites_on_a_hand_edit_of_either_side() -> None:
    status = load_status(ROOT / "docs" / "status.yml")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    hand_edited = readme.replace("| Built", "| Planned", 1)
    assert hand_edited != readme and splice(hand_edited, status) != hand_edited
    data_edited = parse_status({**GOOD, "rows": [*rows_of(status), {"piece": "`new`", "state": "Built"}]})
    assert splice(readme, data_edited) != readme


def test_the_script_check_passes_here_and_fails_on_a_stale_copy(tmp_path: Path) -> None:
    gen = script()
    assert gen.main(["--check"]) == 0
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "status.yml").write_bytes((ROOT / "docs" / "status.yml").read_bytes())
    readme = (ROOT / "README.md").read_text(encoding="utf-8").replace("| Built", "| Stale", 1)
    (tmp_path / "README.md").write_text(readme, encoding="utf-8")
    assert gen.main(["--check"], root=tmp_path) == 1
    assert gen.main(["--write"], root=tmp_path) == 0
    assert gen.main(["--check"], root=tmp_path) == 0


@pytest.mark.parametrize(
    "data",
    [
        [],
        {**GOOD, "extra": 1},
        {"checked": "2026-11-29", "base": "047cee0"},
        {**GOOD, "checked": "yesterday"},
        {**GOOD, "checked": "2026-02-31"},
        {**GOOD, "checked": "2026-11-29\n"},
        {**GOOD, "checked": "٢٠٢٦-11-29"},
        {**GOOD, "base": "047cee0\n"},
        {**GOOD, "base": "047cee0\x00"},
        {**GOOD, "rows": [{"piece": "a\x1bb", "state": "c"}]},
        {**GOOD, "rows": [{"piece": "a", "state": "b\x7f"}]},
        {**GOOD, "base": "XYZ"},
        {**GOOD, "rows": []},
        {**GOOD, "rows": [{"piece": "a"}]},
        {**GOOD, "rows": [{"piece": "a", "state": "b", "more": "c"}]},
        {**GOOD, "rows": [{"piece": "a|b", "state": "c"}]},
        {**GOOD, "rows": [{"piece": "a", "state": "two\nlines"}]},
        {**GOOD, "rows": [{"piece": "a", "state": "x \N{EM DASH} y"}]},
        {**GOOD, "rows": [{"piece": "a", "state": 5}]},
        {**GOOD, "rows": [{"piece": "a", "state": "x" * 2001}]},
    ],
)
def test_a_malformed_data_file_is_refused(data: object) -> None:
    with pytest.raises(ConfigError):
        parse_status(data)


def test_the_loader_is_strict_and_bounded(tmp_path: Path) -> None:
    good = tmp_path / "s.yml"
    good.write_text('checked: "2026-11-29"\nbase: "047cee0"\nrows:\n  - {piece: a, state: b}\n', encoding="utf-8")
    assert load_status(good).rows == (("a", "b"),)
    for name, text in {
        "dup": 'checked: "2026-11-29"\nchecked: "2026-11-30"\nbase: "047cee0"\nrows:\n  - {piece: a, state: b}\n',
        "alias": 'checked: "2026-11-29"\nbase: &b "047cee0"\nrows:\n  - {piece: a, state: *b}\n',
        "yaml": "rows: [",
    }.items():
        path = tmp_path / f"{name}.yml"
        path.write_text(text, encoding="utf-8")
        with pytest.raises(ConfigError):
            load_status(path)
    big = tmp_path / "big.yml"
    big.write_bytes(b"#" * (MAX_FILE_BYTES + 1))
    with pytest.raises(ConfigError, match="larger"):
        load_status(big)
    link = tmp_path / "link.yml"
    link.symlink_to(good)
    with pytest.raises(ConfigError, match="cannot read"):
        load_status(link)
    with pytest.raises(ConfigError, match="cannot read"):
        load_status(tmp_path / "missing.yml")


def test_splice_needs_both_markers_once_in_order() -> None:
    status = parse_status(GOOD)
    assert render_table(status) in splice(f"a\n{BEGIN}\nold\n{END}\nb\n", status)
    for bad in ("none", f"{BEGIN}\n{BEGIN}\n{END}", f"{END}\n{BEGIN}", BEGIN):
        with pytest.raises(ConfigError):
            splice(bad, status)
