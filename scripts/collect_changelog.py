#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Collect changelog fragments into a release section."""

from __future__ import annotations

import argparse
import contextlib
import os
import re
import stat
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHANGELOG = ROOT / "CHANGELOG.md"
FRAGMENTS = ROOT / "changelog.d"
KINDS = ("added", "changed", "fixed", "policy")
FRAGMENT_NAME = re.compile(r"^([0-9]+)\.(added|changed|fixed|policy)\.md$")


class CollectionError(ValueError):
    """The changelog inputs cannot be collected safely."""


def read_fragments() -> list[tuple[int, str, Path, str]]:
    found: list[tuple[int, str, Path, str]] = []
    for path in sorted(FRAGMENTS.glob("*.md")):
        if path.name == "README.md":
            continue
        match = FRAGMENT_NAME.fullmatch(path.name)
        if match is None:
            raise CollectionError(f"malformed changelog fragment: {path.relative_to(ROOT)}")
        if path.is_symlink() or not path.is_file():
            raise CollectionError(f"changelog fragment is not a regular file: {path.relative_to(ROOT)}")
        text = path.read_text(encoding="utf-8").strip()
        if not text:
            raise CollectionError(f"empty changelog fragment: {path.relative_to(ROOT)}")
        found.append((int(match.group(1)), match.group(2), path, text))
    seen: dict[int, Path] = {}
    for number, _, path, _ in sorted(found, key=lambda item: (item[0], item[2].name)):
        if number in seen:
            raise CollectionError(
                f"one changelog fragment per number: {seen[number].relative_to(ROOT)} and {path.relative_to(ROOT)}"
            )
        seen[number] = path
    return sorted(found, key=lambda item: (item[0], item[2].name))


def require_regular_changelog() -> None:
    if not stat.S_ISREG(os.lstat(CHANGELOG).st_mode):
        raise CollectionError(f"CHANGELOG.md is not a regular file: {CHANGELOG.relative_to(ROOT)}")


def bullet(text: str) -> str:
    if text.startswith("- "):  # already a bullet list (a migrated block): keep every line as written
        return text
    lines = text.splitlines()
    return "- " + lines[0] + "".join(f"\n  {line}" for line in lines[1:])


def build_section(version: str, date: str, fragments: list[tuple[int, str, Path, str]]) -> str:
    sections = [f"## {version} ({date})"]
    for kind in KINDS:
        entries = [text for _, entry_kind, _, text in fragments if entry_kind == kind]
        if entries:
            sections.extend(("", f"### {kind.title()}", "", "\n".join(bullet(text) for text in entries)))
    return "\n".join(sections) + "\n"


def insert_section(changelog: str, section: str) -> str:
    lines = changelog.splitlines(keepends=True)
    starts = [index for index, line in enumerate(lines) if line.rstrip("\r\n") == "## Unreleased"]
    if len(starts) != 1:
        raise CollectionError("CHANGELOG.md must contain exactly one ## Unreleased heading")
    start = starts[0] + 1
    insertion = next((index for index in range(start, len(lines)) if lines[index].startswith("## ")), len(lines))
    prefix = "".join(lines[:insertion]).rstrip() + "\n\n"
    suffix = "".join(lines[insertion:]).lstrip()
    return prefix + section + ("\n" + suffix if suffix else "")


def write_atomic(path: Path, text: str) -> None:
    mode = path.stat().st_mode & 0o777
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        os.fchmod(descriptor, mode)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary)
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("date")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    try:
        fragments = read_fragments()
        if not fragments:
            raise CollectionError("no changelog fragments found")
        section = build_section(args.version, args.date, fragments)
        if args.dry_run:
            print(section, end="")
        else:
            require_regular_changelog()
            write_atomic(CHANGELOG, insert_section(CHANGELOG.read_text(encoding="utf-8"), section))
        for _, _, path, _ in fragments:
            print(f"remove: {path.relative_to(ROOT)}")
    except (CollectionError, OSError, UnicodeError) as error:
        print(f"collect-changelog: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
