# SPDX-License-Identifier: Apache-2.0
"""What `safo-suite` adds around a pytest run: a tool preflight, compact pytest arguments and a summary from the output.

A full suite on a target that lacks one tool (the runner image had no `ssh-keygen`) produced about 21,700 setup errors
and a 4 million line log. Three guards: `probe_command` is a tiny command run through the same path first, listing the
tools the tests call that the target lacks; `compact_command` adds quiet output, one-line tracebacks and a failure cap
(never over an option the caller gave); `Summary` reads the output line by line as it streams and reports the final
line, the failed and errored counts and the top causes grouped by message, so no one reads the log itself.
"""

from __future__ import annotations

import os
import re
from collections import Counter
from collections.abc import Iterable, Sequence

# Core tools every Python/shell test suite needs on the target. Tooling that individual repositories
# may skip or only use optionally (such as ssh-keygen since SAFO #720) stays optional unless
# explicitly required via config, CLI (--require-tool), or [tool.safo.suite].required_tools.
REQUIRED_TOOLS = ("git", "bash", "sh", "python3")
OPTIONAL_TOOLS = ("ssh-keygen", "gh", "node", "curl", "jq", "rsync", "unshare", "nft", "systemd-analyze", "docker")
TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")
MAX_EXTRA_REQUIRED_TOOLS = 32
PROBE_PREFIX = "safo-probe"
# A constant script; the tool names are positional arguments, never part of the script text.
PROBE_SCRIPT = (
    'for t in "$@"; do if command -v "$t" >/dev/null 2>&1; then echo "safo-probe ok $t"; '
    'else echo "safo-probe missing $t"; fi; done'
)
_PROBE_LINE = re.compile(r"safo-probe (ok|missing) ([A-Za-z0-9._+-]{1,64})")
MAX_CAUSES = 2000
TOP_CAUSES = 5
DEFAULT_MAXFAIL = 500


def probe_command(tools: Sequence[str] = (*REQUIRED_TOOLS, *OPTIONAL_TOOLS)) -> tuple[str, ...]:
    return ("sh", "-c", PROBE_SCRIPT, PROBE_PREFIX, *tools)


def parse_probe(lines: Iterable[str]) -> tuple[set[str], set[str]]:
    """(present, missing) tool names from the probe's output; anything else in it is ignored."""
    present: set[str] = set()
    missing: set[str] = set()
    for line in lines:
        found = _PROBE_LINE.fullmatch(line.strip())
        if found:
            (present if found.group(1) == "ok" else missing).add(found.group(2))
    return present, missing


def is_pytest(command: Sequence[str]) -> bool:
    if not command:
        return False
    first = os.path.basename(command[0])
    if first in ("pytest", "py.test"):
        return True
    return first.startswith("python") and tuple(command[1:3]) == ("-m", "pytest")


def compact_command(command: Sequence[str], maxfail: int = DEFAULT_MAXFAIL) -> tuple[str, ...]:
    """The pytest command with quiet output, one-line tracebacks, short failure lines and a failure cap added right
    after the pytest word, each only when the caller did not already choose that aspect. Others come back unchanged."""
    if not is_pytest(command):
        return tuple(command)
    at = 1 if os.path.basename(command[0]) in ("pytest", "py.test") else 3
    rest = command[at:]

    def given(*prefixes: str) -> bool:
        return any(a.startswith(prefixes) for a in rest if a != "--")

    added: list[str] = []
    if not given("-q", "--quiet", "-v", "--verbose"):
        added.append("-q")
    if not given("--tb"):
        added.append("--tb=line")
    if not given("-r"):
        added.append("-rfE")
    if not given("--maxfail", "-x", "--exitfirst"):
        added.append(f"--maxfail={maxfail}")
    return (*command[:at], *added, *rest)


_RESULT = re.compile(
    r"^(?:=+ )?((?:\d+ (?:failed|passed|errors?|skipped|xfailed|xpassed|warnings?|deselected|rerun)(?:, )?)+)"
    r" in [0-9.]+s(?: \([^)]*\))?(?: =+)?$"
)
_COUNT = re.compile(r"(\d+) (failed|passed|errors?|skipped|xfailed|xpassed|warnings?|deselected|rerun)")
_LISTED = re.compile(r"^(FAILED|ERROR) (\S+)(?: - (.*))?$")
_STOPPED = re.compile(r"stopping after (\d+) (failures?|errors?)")
_PATH = re.compile(r"/[^\s'\":]+")
_NUMBER = re.compile(r"\d+")


def normalize(message: str) -> str:
    """A grouping key: paths and numbers replaced, one line, at most 160 characters."""
    text = _NUMBER.sub("N", _PATH.sub("<path>", message.strip()))
    return text[:160] or "(no message)"


class Summary:
    """Feed it every output line; it keeps counts and a bounded table of causes, never the lines."""

    def __init__(self) -> None:
        self.result_line: str | None = None
        self.counts: dict[str, int] = {}
        self.listed: Counter[str] = Counter()
        self.causes: Counter[str] = Counter()
        self.other = 0
        self.stopped: tuple[int, str] | None = None
        self.lines = 0

    def feed(self, line: str) -> None:
        self.lines += 1
        text = line.rstrip("\r\n")
        found = _RESULT.match(text)
        if found:
            self.result_line = text.strip("= ").strip()
            self.counts = {}
            for number, name in _COUNT.findall(found.group(1)):
                self.counts[
                    "error" if name.startswith("error") else name.rstrip("s") if name.startswith("warning") else name
                ] = int(number)
            return
        listed = _LISTED.match(text)
        if listed:
            self.listed[listed.group(1)] += 1
            key = normalize(listed.group(3) or "")
            if key in self.causes or len(self.causes) < MAX_CAUSES:
                self.causes[key] += 1
            else:
                self.other += 1
            return
        stop = _STOPPED.search(text)
        if stop:
            self.stopped = (int(stop.group(1)), stop.group(2))

    def failed(self) -> int:
        return self.counts.get("failed", self.listed["FAILED"])

    def errored(self) -> int:
        return self.counts.get("error", self.listed["ERROR"])

    def seen(self) -> bool:
        return self.result_line is not None or bool(self.listed)

    def report(self) -> list[str]:
        """The summary as lines, or nothing when the output did not look like a pytest run."""
        if not self.seen():
            return []
        out = [
            f"summary: {self.result_line}"
            if self.result_line
            else "summary: no pytest result line was seen (the run may have been cut off)"
        ]
        out.append(f"failed={self.failed()} errored={self.errored()}")
        if self.stopped:
            out.append(f"stopped early: pytest stopped after {self.stopped[0]} {self.stopped[1]} (the maxfail cap)")
        top = self.causes.most_common(TOP_CAUSES)
        if top:
            out.append("top causes, grouped by message:")
            out += [f"  {n} x {key}" for key, n in top]
            rest = sum(self.causes.values()) - sum(n for _, n in top) + self.other
            if rest:
                out.append(f"  {rest} more in other causes")
        return out


def summarize_lines(lines: Iterable[str]) -> Summary:
    summary = Summary()
    for line in lines:
        summary.feed(line)
    return summary


def summarize_log(path: str | os.PathLike[str]) -> Summary:
    """The summary of a log file, read one bounded line at a time."""
    summary = Summary()
    with open(path, "rb") as handle:
        for raw in iter(lambda: handle.readline(65_536), b""):
            summary.feed(raw.decode("utf-8", "replace"))
    return summary
