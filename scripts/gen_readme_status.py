#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Write or check the README status table, which is generated from docs/status.yml.

scripts/gen_readme_status.py --write     regenerate the table inside README.md
scripts/gen_readme_status.py --check     exit 1 if README.md is not what docs/status.yml renders
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from safo.errors import SafoError  # noqa: E402
from safo.readme_status import load_status, splice  # noqa: E402

DATA = ROOT / "docs" / "status.yml"
README = ROOT / "README.md"


def main(argv: list[str] | None = None, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write", action="store_true")
    group.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    readme = root / "README.md"
    try:
        current = readme.read_text(encoding="utf-8")
        want = splice(current, load_status(root / "docs" / "status.yml"))
    except (SafoError, OSError) as err:
        print(f"error: {err}", file=sys.stderr)
        return 1
    if args.write:
        readme.write_text(want, encoding="utf-8")
        print("wrote README.md")
        return 0
    if want != current:
        print("README.md status table is stale: run scripts/gen_readme_status.py --write", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
