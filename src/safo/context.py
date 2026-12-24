# SPDX-License-Identifier: Apache-2.0
"""What a mode receives: the validated board, an authenticated client and the streams."""

from __future__ import annotations

import datetime as dt
import subprocess
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, TextIO

from safo import output
from safo.errors import ConfigError

if TYPE_CHECKING:
    from safo.graphql import Client
    from safo.schema import Board
    from safo.tracking import Resolver


@dataclass
class Context:
    board: Board
    client: Client
    out: TextIO
    today: dt.date
    env: Mapping[str, str] = field(repr=False)

    def say(self, line: str = "") -> None:
        """One log line, escaped: nothing printed can act as a workflow command."""
        output.write(self.out, line)

    def block(self, lines: Iterable[str]) -> None:
        """Several lines of untrusted text inside `::stop-commands::`, resumed even if writing them fails."""
        output.block(self.out, lines)


@dataclass
class LocalContext:
    """What a mode that needs no board receives: streams, the environment, the clock and the two things it may run.

    `home` comes from $HOME in `env`, never from the account database, so a test points it at a temporary
    directory and the real home directory is never read.
    """

    out: TextIO
    env: Mapping[str, str] = field(repr=False)
    now: dt.datetime
    run: Callable[..., Any] = subprocess.run
    which_override: Callable[[str], str | None] | None = None
    dry_run: bool = False
    stdin: TextIO | None = None  # what a hook reads its event from; None means the process's own standard input
    repo_lookup: Callable[[str], str | None] | None = None  # working directory -> owner/name; None means origin's URL
    issue_lookup: Resolver | None = None  # how the dispatch guard checks a brief's issue; None means `gh issue view`
    err: TextIO | None = None  # where a warning goes (the command line wires its stderr); None drops warnings

    def warn(self, line: str) -> None:
        """One warning line, escaped, on the error stream when there is one. Never part of a command's result."""
        if self.err is not None:
            output.write(self.err, line)

    @property
    def which(self) -> Callable[[str], str | None]:
        """Find `gh` on the absolute PATH entries of `env`, not the process's: an empty PATH finds nothing.
        A session whose working directory is the home directory still finds a `gh` under it (#357)."""
        if self.which_override is not None:
            return self.which_override

        def _find(name: str) -> str | None:
            if name != "gh":
                return None
            from safo.credentials import find_gh

            return find_gh(self.env, home_ok=True)

        return _find

    @property
    def home(self) -> Path:
        value = self.env.get("HOME", "")
        if not value:
            raise ConfigError("HOME is not set, so there is nowhere to look for the agents' session files")
        return Path(value)

    def say(self, line: str = "") -> None:
        """One log line, escaped: nothing printed can act as a workflow command."""
        output.write(self.out, line)
