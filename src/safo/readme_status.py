# SPDX-License-Identifier: Apache-2.0
"""The README status table, generated from docs/status.yml so it cannot rot (#740).

`load_status` reads the data file the way the other config files are read: through `bounded.read_bounded` (a regular
file, no symlink, size cap) and `schema._safe_load` (no duplicate keys, anchors or aliases, bounded depth), then checks
the shape and names the problem. `render_table` makes the Markdown; `splice` puts it between two marker lines in the
README. `scripts/gen_readme_status.py --check` fails when the README is not what the data file renders.
"""

from __future__ import annotations

import datetime
import re
from dataclasses import dataclass
from pathlib import Path

from safo import bounded
from safo.errors import ConfigError
from safo.schema import _safe_load

MAX_FILE_BYTES = 128 * 1024
MAX_ROWS = 200
MAX_CELL = 2000
BEGIN = "<!-- status:begin (generated from docs/status.yml by scripts/gen_readme_status.py; do not edit) -->"
END = "<!-- status:end -->"
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}", re.ASCII)
_BASE = re.compile(r"[0-9a-f]{7,40}", re.ASCII)
# C0 and C1 controls, DEL and the Unicode line and paragraph separators: nothing that can end or start a line
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_KEYS = {"checked", "base", "rows"}
_ROW_KEYS = {"piece", "state"}


@dataclass(frozen=True)
class Status:
    checked: str
    base: str
    rows: tuple[tuple[str, str], ...]


def _is_calendar_date(text: str) -> bool:
    try:
        datetime.date.fromisoformat(text)
    except ValueError:
        return False
    return True


def _cell(value: object, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{where}: must be a non-empty string")
    if len(value) > MAX_CELL:
        raise ConfigError(f"{where}: longer than {MAX_CELL} characters")
    if _CONTROL.search(value) or "|" in value:
        raise ConfigError(f"{where}: must be one line of printable text with no pipe character")
    if "\N{EM DASH}" in value:
        raise ConfigError(f"{where}: no em dash")
    return value.strip()


def parse_status(data: object) -> Status:
    if not isinstance(data, dict) or set(data) != _KEYS:
        raise ConfigError(f"status file: must be a mapping with exactly the keys {sorted(_KEYS)}")
    checked, base = data["checked"], data["base"]
    if not isinstance(checked, str) or not _DATE.fullmatch(checked) or not _is_calendar_date(checked):
        raise ConfigError("status file: checked must be a quoted YYYY-MM-DD calendar date")
    if not isinstance(base, str) or not _BASE.fullmatch(base):
        raise ConfigError("status file: base must be a quoted lowercase hex commit prefix")
    rows = data["rows"]
    if not isinstance(rows, list) or not rows or len(rows) > MAX_ROWS:
        raise ConfigError(f"status file: rows must be a list of 1 to {MAX_ROWS} items")
    out: list[tuple[str, str]] = []
    for index, row in enumerate(rows, 1):
        if not isinstance(row, dict) or set(row) != _ROW_KEYS:
            raise ConfigError(f"status file: row {index} must be a mapping with exactly piece and state")
        out.append((_cell(row["piece"], f"row {index} piece"), _cell(row["state"], f"row {index} state")))
    return Status(checked, base, tuple(out))


def load_status(path: Path) -> Status:
    try:
        raw = bounded.read_bounded(path, MAX_FILE_BYTES + 1)
    except OSError as err:
        raise ConfigError(f"status file: cannot read it ({err.__class__.__name__})") from None
    if len(raw) > MAX_FILE_BYTES:
        raise ConfigError(f"status file: larger than {MAX_FILE_BYTES} bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ConfigError("status file: not UTF-8") from None
    return parse_status(_safe_load(text, "status file"))


def render_table(status: Status) -> str:
    lines = [
        f"Checked {status.checked} against `main` at {status.base}.",
        "",
        "| Piece | State |",
        "|---|---|",
        *(f"| {piece} | {state} |" for piece, state in status.rows),
    ]
    return "\n".join(lines) + "\n"


def splice(readme: str, status: Status) -> str:
    """The README with the text between the two marker lines replaced; the markers must each appear once."""
    if readme.count(BEGIN) != 1 or readme.count(END) != 1 or readme.index(BEGIN) > readme.index(END):
        raise ConfigError("README: the status markers must each appear exactly once, begin before end")
    head, rest = readme.split(BEGIN, 1)
    _, tail = rest.split(END, 1)
    return f"{head}{BEGIN}\n\n{render_table(status)}\n{END}{tail}"
