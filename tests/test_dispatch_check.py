# SPDX-License-Identifier: Apache-2.0
"""`safo dispatch-check` (#1102): the Agent-tool dispatch rules, reused as a library for a worker that is not started
through the Agent tool. Exit 0 allows, exit 2 denies with the reason on stderr, any error denies."""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import io
from pathlib import Path

import pytest
import yaml

from agentsdata import ROOT, agents_dict
from safo import dispatchcheck
from safo.context import LocalContext
from safo.modes import dispatch_check
from safo.tracking import Resolver

GOOD = "owner/repo#7"
BRIEF_OK = f"issue: {GOOD}\nlocal-llm: n/a - code implementation\nresearch: n/a - repo only\nDo the task.\n"
BRIEF_NO_ISSUE = "local-llm: n/a - code implementation\nresearch: n/a - repo only\nDo the task.\n"


def write_tracked_agents(
    path: Path, *, extra_codex_model: str = "", gated: bool = False, no_codex_model: bool = False
) -> Path:
    """The shipped routing with one repository the briefs may cite, and the evidence its profiles point at. An extra
    codex agent can be added for a model the shipped file does not list, optionally gated behind the owner's OK."""
    data = agents_dict()
    if no_codex_model:
        del data["agents"]["codex"]["model"]  # as if no agent named the general model
    if extra_codex_model:
        data["agents"]["codex-extra"] = {
            **copy.deepcopy(data["agents"]["codex-cyber"]),  # a deep copy: YAML aliases are refused
            "model": extra_codex_model,
            "approval_required": gated,
        }
    data["hooks"] = {**data.get("hooks", {}), "tracking_repos": ["owner/repo"]}
    path.write_text(yaml.safe_dump(data))
    path.chmod(0o600)
    lessons = path.parent / "docs" / "lessons.md"
    lessons.parent.mkdir(exist_ok=True)
    lessons.write_bytes((ROOT / "docs" / "lessons.md").read_bytes())
    return path


def open_issue(ref: object) -> str:
    return "open"


@pytest.fixture
def home(tmp_path: Path) -> Path:
    folder = tmp_path / "home" / ".config" / "safo"
    folder.mkdir(parents=True)
    write_tracked_agents(folder / "agents.yaml")
    return tmp_path / "home"


def context(home: Path, lookup: Resolver, err: io.StringIO) -> LocalContext:
    return LocalContext(
        io.StringIO(),
        {"HOME": str(home), "PATH": "/usr/bin:/bin"},
        dt.datetime.now(dt.UTC),
        issue_lookup=lookup,
        err=err,
    )


def run(
    home: Path, brief: str, client: str = "codex", *, lookup: Resolver = open_issue, model: str = "gpt-6-sol"
) -> tuple[int, str]:
    err = io.StringIO()
    brief_file = home.parent / "brief.txt"
    brief_file.write_text(brief)
    args = argparse.Namespace(client=client, brief_file=str(brief_file), model=model, agents="", agents_local="")
    code = dispatch_check.run(context(home, lookup, err), args)
    return code, err.getvalue()


def test_a_valid_codex_brief_is_allowed(home: Path) -> None:
    assert run(home, BRIEF_OK) == (0, "")


def test_a_brief_without_an_issue_line_is_denied_with_the_reason(home: Path) -> None:
    code, err = run(home, BRIEF_NO_ISSUE)
    assert code == 2
    assert "issue" in err.lower()


def test_a_closed_issue_is_denied(home: Path) -> None:
    code, err = run(home, BRIEF_OK, lookup=lambda ref: "closed")
    assert code == 2 and err


def test_a_brief_without_a_local_step_is_denied(home: Path) -> None:
    code, err = run(home, f"issue: {GOOD}\nresearch: n/a - repo only\nDo the task.\n")
    assert code == 2
    assert "local" in err.lower()


def test_a_lookup_that_raises_fails_closed(home: Path) -> None:
    def boom(ref: object) -> str:
        raise RuntimeError("tracker down")

    code, err = run(home, BRIEF_OK, lookup=boom)
    assert code == 2 and err


def test_a_missing_brief_file_fails_closed(home: Path) -> None:
    err = io.StringIO()
    args = argparse.Namespace(client="codex", brief_file=str(home / "nope.txt"), model="", agents="", agents_local="")
    assert dispatch_check.run(context(home, open_issue, err), args) == 2
    assert err.getvalue()


def test_a_missing_agents_file_fails_closed(home: Path) -> None:
    (home / ".config" / "safo" / "agents.yaml").unlink()
    code, err = run(home, BRIEF_OK)
    assert code == 2 and err


def test_an_unknown_client_is_refused_by_the_parser() -> None:
    parser = argparse.ArgumentParser()
    dispatch_check.add_arguments(parser)
    with pytest.raises(SystemExit):
        parser.parse_args(["--client", "bash", "--brief-file", "x"])


@pytest.mark.parametrize("client", ["codex", "agy", "claude"])
def test_a_missing_model_is_denied_for_every_client(home: Path, client: str) -> None:
    code, err = run(home, BRIEF_OK, client=client, model="")
    assert code == 2 and "model" in err.lower()


def test_claude_with_an_explicit_model_is_allowed(home: Path) -> None:
    assert run(home, BRIEF_OK, client="claude", model="sonnet")[0] == 0


def test_a_gated_model_gets_the_approval_rule(home: Path) -> None:
    code, err = run(home, BRIEF_OK, client="claude", model="opus")
    assert code == 2
    assert "approval" in err.lower() or "ok" in err.lower()


def test_the_library_denies_on_an_empty_brief(home: Path) -> None:
    ctx = context(home, open_issue, io.StringIO())
    result = dispatchcheck.check_brief(ctx, argparse.Namespace(agents="", agents_local=""), "codex", "", "")
    assert not result.allowed and result.reasons
