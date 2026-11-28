#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Write or check the generated table in docs/untrusted-model-paths.md.

python scripts/gen_model_paths.py --write
python scripts/gen_model_paths.py --check
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from safo.model_paths import render_model_paths_table  # noqa: E402

PAGE = ROOT / "docs" / "untrusted-model-paths.md"
START = "<!-- BEGIN MODEL PATHS TABLE -->\n"
END = "<!-- END MODEL PATHS TABLE -->"


def rendered_page() -> str:
    text = PAGE.read_text(encoding="utf-8")
    before, rest = text.split(START, 1)
    _, after = rest.split(END, 1)
    return before + START + render_model_paths_table() + END + after


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write", action="store_true")
    group.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    rendered = rendered_page()
    if args.write:
        PAGE.write_text(rendered, encoding="utf-8")
        print(f"wrote {PAGE.relative_to(ROOT)}")
        return 0
    if PAGE.read_text(encoding="utf-8") != rendered:
        print(
            "error: docs/untrusted-model-paths.md is stale: run python scripts/gen_model_paths.py --write",
            file=sys.stderr,
        )
        return 1
    print("ok: docs/untrusted-model-paths.md matches MODEL_PATHS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
