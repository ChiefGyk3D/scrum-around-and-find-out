# SPDX-License-Identifier: Apache-2.0
"""Behavior tests for scripts/collect_changelog.py.

The script runs in-process from a copy placed under a temporary repository's scripts/ directory, so its ROOT resolves
to that temporary repository and no subprocess is started.
"""

from __future__ import annotations

import importlib.util
import shutil
from pathlib import Path
from types import ModuleType
from typing import NamedTuple

import pytest

SCRIPT = Path(__file__).parent.parent / "scripts" / "collect_changelog.py"


class Done(NamedTuple):
    returncode: int
    stdout: str
    stderr: str


def repository(tmp_path: Path) -> tuple[Path, ModuleType]:
    root = tmp_path / "repo"
    scripts = root / "scripts"
    fragments = root / "changelog.d"
    scripts.mkdir(parents=True)
    fragments.mkdir()
    copied = scripts / SCRIPT.name
    shutil.copyfile(SCRIPT, copied)
    (root / "CHANGELOG.md").write_text(
        "# Changelog\n\n## Unreleased\n\nRelease notes are collected from fragments.\n\n"
        "## 0.1.0 (2026-01-01)\n\n- Old entry\n",
        encoding="utf-8",
    )
    spec = importlib.util.spec_from_file_location("collect_changelog_under_test", copied)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert root == module.ROOT, "the copied script must resolve ROOT to the temporary repository"
    return root, module


def run(module: ModuleType, capsys: pytest.CaptureFixture[str], *args: str) -> Done:
    returncode = module.main(list(args))
    captured = capsys.readouterr()
    return Done(returncode, captured.out, captured.err)


def test_fragments_are_grouped_by_type_and_ordered_by_number(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root, module = repository(tmp_path)
    fragments = root / "changelog.d"
    (fragments / "20.fixed.md").write_text("Twentieth fix", encoding="utf-8")
    (fragments / "3.fixed.md").write_text("Third fix", encoding="utf-8")
    (fragments / "10.added.md").write_text("New command", encoding="utf-8")
    (fragments / "2.policy.md").write_text("New policy", encoding="utf-8")
    done = run(module, capsys, "0.2.0", "2026-11-29")
    assert done.returncode == 0, done.stderr
    changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    assert changelog == (
        "# Changelog\n\n## Unreleased\n\nRelease notes are collected from fragments.\n\n"
        "## 0.2.0 (2026-11-29)\n\n"
        "### Added\n\n- New command\n\n"
        "### Fixed\n\n- Third fix\n- Twentieth fix\n\n"
        "### Policy\n\n- New policy\n\n"
        "## 0.1.0 (2026-01-01)\n\n- Old entry\n"
    )
    assert done.stdout.splitlines() == [
        "remove: changelog.d/2.policy.md",
        "remove: changelog.d/3.fixed.md",
        "remove: changelog.d/10.added.md",
        "remove: changelog.d/20.fixed.md",
    ]
    assert all(path.exists() for path in fragments.glob("*.md"))


def test_dry_run_prints_the_section_without_editing_the_changelog(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root, module = repository(tmp_path)
    fragment = root / "changelog.d" / "7.changed.md"
    fragment.write_text("Changed behavior", encoding="utf-8")
    before = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    done = run(module, capsys, "--dry-run", "0.2.0", "2026-11-29")
    assert done.returncode == 0, done.stderr
    assert done.stdout == (
        "## 0.2.0 (2026-11-29)\n\n### Changed\n\n- Changed behavior\nremove: changelog.d/7.changed.md\n"
    )
    assert (root / "CHANGELOG.md").read_text(encoding="utf-8") == before
    assert fragment.exists()


def test_readme_is_ignored(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root, module = repository(tmp_path)
    fragments = root / "changelog.d"
    (fragments / "README.md").write_text("Instructions, not a fragment.", encoding="utf-8")
    (fragments / "8.added.md").write_text("Useful feature", encoding="utf-8")
    done = run(module, capsys, "--dry-run", "0.2.0", "2026-11-29")
    assert done.returncode == 0, done.stderr
    assert "Instructions" not in done.stdout
    assert "remove: changelog.d/README.md" not in done.stdout
    assert "- Useful feature" in done.stdout


def test_malformed_fragment_name_is_refused_and_named(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root, module = repository(tmp_path)
    malformed = root / "changelog.d" / "not-a-number.fixed.md"
    malformed.write_text("A fix", encoding="utf-8")
    before = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    done = run(module, capsys, "0.2.0", "2026-11-29")
    assert done.returncode == 2
    assert "changelog.d/not-a-number.fixed.md" in done.stderr
    assert (root / "CHANGELOG.md").read_text(encoding="utf-8") == before
    assert malformed.exists()


def test_multi_bullet_fragment_passes_through_unwrapped(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root, module = repository(tmp_path)
    text = "- First entry\n  continued line\n- Second entry\n"
    (root / "changelog.d" / "5.added.md").write_text(text, encoding="utf-8")
    done = run(module, capsys, "--dry-run", "0.2.0", "2026-11-29")
    assert done.returncode == 0, done.stderr
    assert "### Added\n\n- First entry\n  continued line\n- Second entry\n" in done.stdout
    assert "- - " not in done.stdout


def test_plain_text_fragment_becomes_one_bullet(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root, module = repository(tmp_path)
    (root / "changelog.d" / "6.fixed.md").write_text("Plain line\nwrapped line", encoding="utf-8")
    done = run(module, capsys, "--dry-run", "0.2.0", "2026-11-29")
    assert done.returncode == 0, done.stderr
    assert "### Fixed\n\n- Plain line\n  wrapped line\n" in done.stdout


def test_duplicate_fragment_number_is_refused_and_both_named(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root, module = repository(tmp_path)
    changed = root / "changelog.d" / "715.changed.md"
    fixed = root / "changelog.d" / "715.fixed.md"
    changed.write_text("Changed behavior", encoding="utf-8")
    fixed.write_text("Fixed behavior", encoding="utf-8")
    before = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    done = run(module, capsys, "0.2.0", "2026-11-29")
    assert done.returncode == 2
    assert "changelog.d/715.changed.md" in done.stderr
    assert "changelog.d/715.fixed.md" in done.stderr
    assert (root / "CHANGELOG.md").read_text(encoding="utf-8") == before
    assert changed.exists() and fixed.exists()


def test_single_migration_fragment_with_prefix_zero_is_accepted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root, module = repository(tmp_path)
    (root / "changelog.d" / "0000.changed.md").write_text("Migrated block", encoding="utf-8")
    done = run(module, capsys, "--dry-run", "0.2.0", "2026-11-29")
    assert done.returncode == 0, done.stderr
    assert "- Migrated block" in done.stdout


def test_symlinked_changelog_is_refused_and_outside_file_untouched(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    root, module = repository(tmp_path)
    outside = tmp_path / "outside-notes.md"
    outside.write_text("Private outside text\n", encoding="utf-8")
    changelog = root / "CHANGELOG.md"
    changelog.unlink()
    changelog.symlink_to(outside)
    (root / "changelog.d" / "9.added.md").write_text("New thing", encoding="utf-8")
    reads: list[Path] = []
    original_read_text = Path.read_text

    def spy_read_text(self: Path, encoding: str | None = None, errors: str | None = None) -> str:
        reads.append(self)
        return original_read_text(self, encoding=encoding, errors=errors)

    monkeypatch.setattr(Path, "read_text", spy_read_text)
    done = run(module, capsys, "0.2.0", "2026-11-29")
    assert done.returncode == 2
    assert "CHANGELOG.md" in done.stderr
    assert not any(path.resolve() == outside.resolve() for path in reads)
    assert outside.read_text(encoding="utf-8") == "Private outside text\n"
    assert changelog.is_symlink()


def test_real_changelog_dry_run_has_no_double_bullet(capsys: pytest.CaptureFixture[str]) -> None:
    spec = importlib.util.spec_from_file_location("collect_changelog_real", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert SCRIPT.parent.parent == module.ROOT
    done = run(module, capsys, "--dry-run", "0.3.0", "2026-12-01")
    assert done.returncode == 0, done.stderr
    assert "remove: changelog.d/0000.changed.md" in done.stdout, "the real fragment must be collected"
    assert "- - " not in done.stdout
