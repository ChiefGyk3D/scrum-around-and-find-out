# SPDX-License-Identifier: Apache-2.0
"""Trusted-path read-only command, positive flag, and operand-root policy checks."""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import PurePosixPath

SHELL_META_RE = re.compile(r"[;|&`$()<>\x00-\x1f\x7f]")
_TRUSTED_BIN_DIRS = frozenset({"/usr/bin", "/bin"})
_SEARCH_CMDS = frozenset({"grep", "zgrep", "rg"})
_FILE_CMDS = frozenset({"ls", "stat", "sha256sum", "head", "tail", "wc", "cat", "file"})
_SEARCH_FLAGS = "-n -i -F -c -l -m --fixed-strings --ignore-case --line-number --count --files-with-matches --max-count"
_CMD_FLAG_TABLE = (
    f"grep:{_SEARCH_FLAGS} -E -H|zgrep:{_SEARCH_FLAGS} -E -H|rg:{_SEARCH_FLAGS} --no-heading|"
    "ls:-l -a -d -1 -h|stat:-c --format|sha256sum:-b -t|head:-n -c --lines --bytes|tail:-n -c --lines --bytes|"
    "wc:-l -c -w --lines --bytes --words|cat:-n -v --number|file:-b -i --brief --mime|ps:-e -f -o --no-headers|"
    "ss:-t -u -l -n -p -a|journalctl:-u -n --since --until --no-pager --utc -o|id:-u -g -n|"
    "uname:-a -r -m -s|date:-u --utc"
)
_ALLOWED_CMD_FLAGS = {k: frozenset(v.split()) for pair in _CMD_FLAG_TABLE.split("|") for k, v in (pair.split(":", 1),)}
_VAL_TABLE = (
    "grep:-m --max-count|zgrep:-m --max-count|rg:-m --max-count|stat:-c --format|"
    "head:-n -c --lines --bytes|tail:-n -c --lines --bytes|ps:-o|journalctl:-u -n --since --until -o"
)
_CMD_VALUE_FLAGS = {k: frozenset(v.split()) for pair in _VAL_TABLE.split("|") for k, v in (pair.split(":", 1),)}


def _in_approved_roots(operand: str, abs_roots: tuple[PurePosixPath, ...]) -> bool:
    if not abs_roots or not operand.startswith("/"):
        return False
    target = PurePosixPath(operand)
    return ".." not in target.parts and any(target.is_relative_to(root) for root in abs_roots)


def check_command_args(args: Sequence[str], evidence_roots: frozenset[str]) -> str | None:
    """Return a denial reason code if args violate trusted-bin, flag, or root policy, else None."""
    if not args:
        return "command_not_allowlisted"
    if any(not isinstance(a, str) or not a or SHELL_META_RE.search(a) for a in args):
        return "shell_metachar_denied"
    if any(".." in PurePosixPath(a).parts for a in args):
        return "path_traversal_denied"
    cmd, p = args[0], PurePosixPath(args[0])
    if not cmd.startswith("/") or str(p.parent) not in _TRUSTED_BIN_DIRS or cmd != f"{p.parent}/{p.name}":
        return "command_path_denied"
    if (allowed := _ALLOWED_CMD_FLAGS.get(p.name)) is None:
        return "command_not_allowlisted"
    val_flags = _CMD_VALUE_FLAGS.get(p.name, frozenset())
    abs_roots = tuple(PurePosixPath(r) for r in evidence_roots if r.startswith("/"))
    after_dd = expect_val = False
    pos_idx = 0
    for arg in args[1:]:
        if expect_val:
            if ("/" in arg or arg.startswith(".")) and not _in_approved_roots(arg, abs_roots):
                return "operand_path_denied"
            expect_val = False
            continue
        if not after_dd and arg == "--":
            after_dd = True
            continue
        if not after_dd and arg.startswith("-"):
            flag = arg.split("=", 1)[0]
            if flag not in allowed or ("=" in arg and flag not in val_flags):
                return "flag_not_allowlisted"
            if "=" in arg:
                val = arg.split("=", 1)[1]
                if ("/" in val or val.startswith(".")) and not _in_approved_roots(val, abs_roots):
                    return "operand_path_denied"
            elif flag in val_flags:
                expect_val = True
            continue
        is_file_pos = (p.name in _FILE_CMDS) or (p.name in _SEARCH_CMDS and pos_idx >= 1)
        if (is_file_pos or "/" in arg or arg.startswith(".")) and not _in_approved_roots(arg, abs_roots):
            return "operand_path_denied"
        pos_idx += 1
    return None
