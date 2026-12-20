#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

if [[ $# -ne 1 ]]; then
    printf 'Usage: %s OUTPUT.tsv\n  MAX_LINES: positive integer (default 400)\n  MAX_COMMITS: positive integer (default 500)\n' "$0" >&2
    exit 2
fi
pytest_available=0
if python3 -c 'import pytest' >/dev/null 2>&1; then
    pytest_available=1
fi
python3 - "$1" "$pytest_available" "${MAX_LINES-400}" "${MAX_COMMITS-500}" <<'PY'
import re
import subprocess
import sys

output, pytest_available = sys.argv[1], sys.argv[2] == "1"
for name, value in zip(("MAX_LINES", "MAX_COMMITS"), sys.argv[3:]):
    if not re.fullmatch(r"[0-9]+", value) or not value.strip("0"):
        sys.exit(f"{name} must be a positive integer")
max_lines, max_commits = map(int, sys.argv[3:])
def git(*args):
    return subprocess.check_output(["git", *args], text=True, errors="surrogateescape")
def is_test(path):
    return re.fullmatch(r"(?:test_.*\.py|.*_test\.py|.*\.bats|test_.*\.sh|.*_test\.sh)", path.rsplit("/", 1)[-1]) is not None
def blocked(path):
    return re.search(r"hooks|guard|approval|token|secret|credential|\.github/workflows|agents\.yaml|settings", path, re.I) is not None

commits = git("log", "--no-merges", "--format=%H", f"-{max_commits}").splitlines()
with open(output, "w", encoding="utf-8") as out:
    for commit in commits:
        message = git("show", "-s", "--format=%B", commit)
        if re.search(r"CVE|hardening|security|injection|sanitiz|vulnerab", message, re.I):
            continue
        parent = git("rev-parse", f"{commit}^",).strip() if git("rev-list", "--parents", "-n", "1", commit).strip().count(" ") else ""
        if not parent:
            continue
        stats = git("diff", "--numstat", "--no-renames", parent, commit).splitlines()
        paths, lines = [], 0
        for row in stats:
            added, deleted, path = row.split("\t", 2)
            if not added.isdigit() or not deleted.isdigit():
                lines = max_lines + 1
                break
            lines += int(added) + int(deleted)
            paths.append(path)
        if lines > max_lines or any(blocked(p) or any(c in p for c in '\t\n\r') for p in paths):
            continue
        tests = [p for p in paths if is_test(p)]
        sources = [p for p in paths if not is_test(p) and re.search(r'\.(py|sh|bash|go|rs|js|ts|tsx|jsx)$', p)]
        if not tests or not sources:
            continue
        kind = "fix"
        for pattern, label in [(r'\b(refactor|refactoring)\b', 'refactor'), (r'\b(docs?|documentation)\b', 'docs'), (r'\btests?\b', 'test'), (r'\b(feat|feature|add|adds)\b', 'feature'), (r'\b(fix|fixes|bug)\b', 'fix')]:
            if re.search(pattern, message, re.I):
                kind = label
                break
        for test in tests:
            if not re.fullmatch(r'[A-Za-z0-9_./-]+', test):
                continue
            if test.endswith('.py'):
                try:
                    content = git('show', f'{commit}:{test}')
                except subprocess.CalledProcessError:
                    continue
                if re.search(r'\b(?:unittest\.TestCase|from unittest import TestCase)\b', content):
                    command = 'python3 -m unittest discover -s tests -p ' + test.rsplit('/', 1)[-1] + ' -q'
                elif pytest_available:
                    command = 'python3 -m pytest -x -q ' + test
                else:
                    continue
            elif test.endswith('.bats'):
                command = 'bats ' + test
            elif test.endswith('.sh'):
                command = 'bash ' + test
            else:
                continue
            out.write('\t'.join([commit, parent, kind, str(lines), command, test, ','.join(sources)]) + '\n')
            break
PY
