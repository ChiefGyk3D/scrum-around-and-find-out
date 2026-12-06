# SPDX-License-Identifier: Apache-2.0
"""Strict, bounded extraction of tracking hints from an issue body."""

from __future__ import annotations

import re
import unicodedata

# Reject oversized bodies rather than accepting a prefix that could hide a second hint.
MAX_BODY = 1_048_576
MAX_LINE = 256
_EPIC = re.compile(r"Epic: (?:(?P<repo>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+))?#(?P<number>[1-9][0-9]{0,8})\Z")
_KIND = re.compile(r"Kind: (.{1,240})\Z")


def tracking_hints(body: str, repo: str, options: set[str]) -> tuple[str | None, tuple[str, int] | None]:
    """Extract unambiguous hints; the caller must verify the Epic is an open issue."""
    if len(body) > MAX_BODY:
        return None, None
    kinds: list[str] = []
    epics: list[tuple[str, int]] = []
    for line in re.split(r"\r\n|\r|\n", body):
        if len(line) > MAX_LINE:
            continue
        if match := _KIND.fullmatch(line):
            value = match.group(1)
            if not any(unicodedata.category(char) == "Cc" for char in value):
                kinds.append(value)
        if match := _EPIC.fullmatch(line):
            epics.append((match.group("repo") or repo, int(match.group("number"))))
    kind = kinds[0] if len(kinds) == 1 and kinds[0] in options else None
    epic = epics[0] if len(epics) == 1 else None
    return kind, epic
