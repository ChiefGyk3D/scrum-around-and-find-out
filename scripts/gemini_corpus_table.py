#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Print each golden-corpus entry's verdict on two source trees as a markdown table (#1010).

    python scripts/gemini_corpus_table.py BEFORE_SRC AFTER_SRC

BEFORE_SRC and AFTER_SRC are `src` directories (for example an unpacked main and this branch). The fixture and the
judging code come from this checkout's tests directory; only the guard code under test differs. Between the two runs
every `safo` module is dropped from the import cache, so the two trees never mix."""

from __future__ import annotations

import sys
from pathlib import Path

TESTS = Path(__file__).resolve().parent.parent / "tests"
sys.path.insert(0, str(TESTS))
import gemini_corpus  # noqa: E402 - the path above must be set first


def run(src: str) -> dict[str, str]:
    for name in [n for n in sys.modules if n == "safo" or n.startswith("safo.")]:
        del sys.modules[name]
    sys.path.insert(0, src)
    try:
        return gemini_corpus.verdicts()
    finally:
        sys.path.remove(src)


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__)
        return 2
    before, after = run(argv[1]), run(argv[2])
    print("| entry | kind | pinned | before | after |")
    print("|---|---|---|---|---|")
    changed = 0
    for e in gemini_corpus.load()["entries"]:
        b, a = before[e["id"]], after[e["id"]]
        changed += b != a
        print(f"| {e['id']} | {e['kind']} | {e['expect']} | {b} | {a}{'' if b == a else ' (changed)'} |")
    print(f"\n{len(before)} entries, {changed} changed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
