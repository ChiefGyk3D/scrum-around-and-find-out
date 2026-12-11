#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Replay real transcripts through the Gemini rules on two source trees (#1010), counts and indexes only.

    python scripts/gemini_replay.py BEFORE_SRC AFTER_SRC TRANSCRIPT_DIR [--max-mb 300]

Walks every `*.jsonl` under TRANSCRIPT_DIR (read-only; files over --max-mb are skipped), takes the `prompt` of every
Agent tool call (a brief) and the `command` of every Bash tool call, and judges each with the entry points the hook
uses: `geminibrief.findings` for a brief and `geminibrief.shell_command_class` for a command. BEFORE_SRC and
AFTER_SRC are `src` directories (for example an unpacked main and this branch); every `safo` module is dropped from
the import cache between them. The report holds counts, the file name and line index of each entry whose verdict
differs, and the guard's fixed reason phrase. Message text is never printed, except the first 100 characters of an
entry that branch denies and main allowed, and only when it holds no protected word and nothing secret-looking."""

from __future__ import annotations

import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

Entry = tuple[str, str, int, str]  # kind, transcript file name, line index, text
SAFE_WORDS = re.compile(
    r"gemini|safo|doppler|prd|image-gen|generativelanguage|googleapis|genai|secret|token|passw|key|credential|"
    r"bearer|authorization|\\x|\$\(|`",
    re.IGNORECASE,
)
TOKENISH = re.compile(r"[A-Za-z0-9_\-+/=]{24,}")


def extract(root: Path, max_mb: int) -> tuple[list[Entry], int]:
    entries: list[Entry] = []
    skipped = 0
    for path in sorted(root.rglob("*.jsonl")):
        if path.stat().st_size > max_mb * 1024 * 1024:
            skipped += 1
            continue
        with path.open(encoding="utf-8", errors="replace") as handle:
            for index, line in enumerate(handle, 1):
                try:
                    record: Any = json.loads(line)
                except ValueError:
                    continue
                message = record.get("message") if isinstance(record, dict) else None
                content = message.get("content") if isinstance(message, dict) else None
                if not isinstance(content, list):
                    continue
                for item in content:
                    if not isinstance(item, dict) or item.get("type") != "tool_use":
                        continue
                    data = item.get("input")
                    if not isinstance(data, dict):
                        continue
                    if item.get("name") in ("Agent", "Task") and isinstance(data.get("prompt"), str):
                        entries.append(("brief", path.name, index, data["prompt"]))
                    elif item.get("name") == "Bash" and isinstance(data.get("command"), str):
                        entries.append(("command", path.name, index, data["command"]))
    return entries, skipped


def judge(src: str, entries: list[Entry]) -> list[tuple[str, str]]:
    """(verdict, reason) per entry, by the guard code under `src`."""
    for name in [n for n in sys.modules if n == "safo" or n.startswith("safo.")]:
        del sys.modules[name]
    sys.path.insert(0, src)
    try:
        from safo import gemini, geminibrief

        out: list[tuple[str, str]] = []
        checker = gemini.PaidOnlyThroughBroker()
        for kind, _name, _index, text in entries:
            try:
                if kind == "brief":
                    found = geminibrief.findings(text, checker, (), None)
                    out.append(("deny", "; ".join(rule for rule, _why in found)) if found else ("allow", ""))
                else:
                    found_class = geminibrief.shell_command_class(text, None)
                    out.append(("deny", found_class) if found_class else ("allow", ""))
            except Exception as error:  # a crash is a visible third verdict, never a silent allow
                out.append(("error", type(error).__name__))
        return out
    finally:
        sys.path.remove(src)


def safe_excerpt(text: str) -> str:
    head = text[:100]
    if SAFE_WORDS.search(text) or TOKENISH.search(text):
        return "(withheld: protected word or secret-looking text)"
    return head.replace("\n", " ")


def main(argv: list[str]) -> int:
    args = [a for a in argv[1:] if not a.startswith("--")]
    max_mb = 300
    if "--max-mb" in argv:
        max_mb = int(argv[argv.index("--max-mb") + 1])
        args = [a for a in args if a != str(max_mb)]
    if len(args) != 3:
        print(__doc__)
        return 2
    before_src, after_src, transcripts = args
    entries, skipped = extract(Path(transcripts), max_mb)
    before, after = judge(before_src, entries), judge(after_src, entries)
    for kind in ("brief", "command"):
        indexes = [i for i, e in enumerate(entries) if e[0] == kind]
        print(f"{kind}s: {len(indexes)}")
        print(f"  main:   {dict(Counter(before[i][0] for i in indexes))}")
        print(f"  branch: {dict(Counter(after[i][0] for i in indexes))}")
    print(f"transcripts skipped over {max_mb} MB: {skipped}")
    allowed_now = [i for i in range(len(entries)) if before[i][0] == "deny" and after[i][0] == "allow"]
    denied_now = [i for i in range(len(entries)) if before[i][0] == "allow" and after[i][0] == "deny"]
    other = [i for i in range(len(entries)) if before[i][0] != after[i][0] and i not in allowed_now + denied_now]
    print(f"(a) branch allows what main denied: {len(allowed_now)}")
    for i in allowed_now:
        print(f"  {entries[i][0]} {entries[i][1]} line {entries[i][2]} main-reason: {before[i][1][:90]}")
    print(f"(b) branch denies what main allowed: {len(denied_now)}")
    for i in denied_now:
        kind, name, index, text = entries[i]
        print(f"  {kind} {name} line {index} reason: {after[i][1][:120]} | start: {safe_excerpt(text)}")
    print(f"other differences (errors): {len(other)}")
    for i in other:
        print(f"  {entries[i][0]} {entries[i][1]} line {entries[i][2]} main={before[i]} branch={after[i]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
