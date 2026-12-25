# SPDX-License-Identifier: Apache-2.0
"""Support for the hooks tests: run `safo hooks` in-process against a private HOME, and build the files it reads."""

from __future__ import annotations

import contextlib
import datetime as dt
import io
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import yaml

from agentsdata import agents_dict
from meterdata import NOW
from safo.agentsfile import load_agents, parse_agents
from safo.cli import main
from safo.hooks import attempt_path, bind_repo, state_path
from safo.modes import hooks as hooks_mode

GUARD_KEY = "GUARD_TIMEOUT_SECONDS"  # by name: the module imports it, so it is not an exported attribute
REAL_STATE_IO_CAP = hooks_mode.NOTICE_IO_CAP_SECONDS
REAL_GUARD_TIMEOUT = vars(hooks_mode)[GUARD_KEY]
HERMETIC_STATE_IO_CAP = 30.0
HERMETIC_GUARD_TIMEOUT = 300  # the host budget is measured from the call, so a stalled runner would eat the real 10 s


@contextlib.contextmanager
def state_io_cap(seconds: float | None = None) -> Iterator[None]:
    """Give the guard roomy time budgets (the state-folder read and the whole hook) so a stalled CI runner cannot trip
    the correct slow-state or out-of-time fail-closed paths in a test about something else. `seconds` sets an explicit
    state cap and keeps the real hook budget (a slow-state test); None applies the roomy defaults, never over a value
    the test set itself. Always restored."""
    saved = hooks_mode.NOTICE_IO_CAP_SECONDS, vars(hooks_mode)[GUARD_KEY]
    if seconds is not None:
        hooks_mode.NOTICE_IO_CAP_SECONDS = seconds
    elif saved == (REAL_STATE_IO_CAP, REAL_GUARD_TIMEOUT):
        hooks_mode.NOTICE_IO_CAP_SECONDS = HERMETIC_STATE_IO_CAP
        vars(hooks_mode)[GUARD_KEY] = HERMETIC_GUARD_TIMEOUT
    try:
        yield
    finally:
        hooks_mode.NOTICE_IO_CAP_SECONDS = saved[0]
        vars(hooks_mode)[GUARD_KEY] = saved[1]


def hooks(
    *argv: str,
    home: Path,
    stdin: str = "",
    now: dt.datetime = NOW,
    env: dict[str, str] | None = None,
    dry_run: bool = False,
    io_cap: float | None = None,
) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    environment = {"HOME": str(home), "PATH": "", **(env or {})}
    if argv and argv[0] == "probe" and not stdin:
        stdin = json.dumps({"hook_event_name": "SessionStart", "session_id": "session-a"})
    with state_io_cap(io_cap):
        code = main(
            [*(["--dry-run"] if dry_run else []), "hooks", *argv],
            env=environment,
            out=out,
            err=err,
            now=now,
            stdin=io.StringIO(stdin),
        )
    return code, out.getvalue(), err.getvalue()


DEFAULT_PUBLIC_REPO = "test/public"


def agents_file(
    path: Path, a_url: str = "http://127.0.0.1:9", b_url: str = "http://127.0.0.1:9", **hooks_over: Any
) -> Path:
    data = agents_dict(a_url, b_url)
    # Default probe_retries=0 in test fixtures so unrelated tests probing closed loopback ports fail fast.
    data["hooks"] = {"probe_retries": 0, **data.get("hooks", {}), **hooks_over}
    repos = dict(data.get("repos") or {})
    repos.setdefault(DEFAULT_PUBLIC_REPO, {"stage": "development", "data_class": "public"})
    data["repos"] = repos
    path.write_text(yaml.safe_dump(data))
    path.chmod(0o600)  # a user's private file: a profile-bearing agents file must not be group or world writable
    return path


# A Jira-style key is checked by shape alone, so most tests need no lookup. It goes first, so a brief that ends in a
# marker still ends in it.
TRACKED = "issue: TEST-1\n"


def assert_allow_output(out: str) -> None:
    if not out:
        return
    rows = out.splitlines()
    assert len(rows) == 1
    data = json.loads(rows[0])
    assert set(data) == {"hookSpecificOutput"}
    output = data["hookSpecificOutput"]
    assert set(output) == {"hookEventName", "additionalContext"}
    assert output["hookEventName"] == "PreToolUse"
    assert output["additionalContext"].startswith("Local LLM: NOT SEEN (state ")
    assert output["additionalContext"].endswith("wait for the answer.")


def dispatch(
    model: str | None = "sonnet",
    prompt: str = "Summarize it.\nlocal-llm: safo local run --shape ci-log-summary",
    *,
    tracked: bool = True,
    **extra: Any,
) -> str:
    """The PreToolUse event Claude Code sends for an Agent tool call. `tracked` adds the issue line the guard wants."""
    prompt = (TRACKED if tracked else "") + prompt
    tool_input: dict[str, Any] = {
        "description": "sentinel-description",
        "prompt": prompt,
        "subagent_type": "general-purpose",
    }
    if model is not None:
        tool_input["model"] = model
    tool_input.update(extra)
    return json.dumps(
        {"hook_event_name": "PreToolUse", "session_id": "session-a", "tool_name": "Agent", "tool_input": tool_input}
    )


def state_folder(home: Path) -> Path:
    return home / ".local" / "state" / "safo" / "hooks"


def probe_file(home: Path, agents: Path | None = None, session: str = "session-a") -> Path:
    if agents is not None:
        doc = load_agents(agents)
    else:
        data = agents_dict()
        data["hooks"] = {"probe_retries": 0, **data.get("hooks", {})}
        repos = dict(data.get("repos") or {})
        repos.setdefault(DEFAULT_PUBLIC_REPO, {"stage": "development", "data_class": "public"})
        data["repos"] = repos
        doc = parse_agents(data)
    return state_path(state_folder(home), session, doc)


def set_probe(
    home: Path,
    *,
    reachable: bool = True,
    age: float = 60.0,
    agents: Path | None = None,
    session: str = "session-a",
    repo: str | None = DEFAULT_PUBLIC_REPO,
) -> None:
    folder = state_folder(home)
    folder.mkdir(parents=True, exist_ok=True)
    state = {"ts": NOW.timestamp() - age, "reachable": reachable, "endpoints": []}
    pfile = probe_file(home, agents, session)
    pfile.write_text(json.dumps(state))
    if repo is not None:
        bind_repo(pfile, repo, "startup")


def block_reprobe(home: Path, agents: Path | None = None, age: float = 1.0) -> None:
    """Record a re-probe attempt a moment ago, so a stale state is not refreshed by the next dispatch."""
    attempt_path(probe_file(home, agents)).write_text(json.dumps({"ts": NOW.timestamp() - age}))


def set_mode(home: Path, mode: str) -> None:
    folder = home / ".config" / "safo"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "mode").write_text(mode + "\n")


def read_log(home: Path) -> list[dict[str, Any]]:
    path = state_folder(home) / "log.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
