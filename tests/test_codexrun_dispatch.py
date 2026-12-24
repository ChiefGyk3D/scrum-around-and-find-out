# SPDX-License-Identifier: Apache-2.0
"""safo-codex-run runs the dispatch check before it starts codex (#1102): a brief with no issue line is refused with
nothing run; a valid brief reaches the fake codex."""

from __future__ import annotations

from pathlib import Path

import pytest

from codexrundata import World, make_world
from gitrepo import git
from safo import codexrun, dispatchcheck
from test_dispatch_check import write_tracked_agents

OK = "issue: owner/repo#7\nlocal-llm: n/a - code implementation\nresearch: n/a - repo only\nReview it.\n"


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> World:
    w = make_world(tmp_path)
    write_tracked_agents(w.home / ".config" / "safo" / "agents.yaml")
    monkeypatch.setattr(dispatchcheck, "make_resolver", lambda ctx: lambda ref: "open")
    return w


def go(w: World) -> int:
    argv = [
        "--class",
        "review",
        "--data-class",
        "public",
        "--prompt-file",
        str(w.prompt),
        "--worktree",
        str(w.worktree),
    ]
    return codexrun.main(argv, env=w.env, home=str(w.home))


def test_a_brief_without_an_issue_line_never_starts_codex(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    world.write_prompt("local-llm: n/a - code implementation\nresearch: n/a - repo only\nReview it.\n")
    assert go(world) == 2
    assert world.calls() == []  # the fake codex recorded nothing: it never ran
    assert world.ledger_all() == []
    assert "issue" in capsys.readouterr().err.lower()


def test_a_valid_brief_reaches_codex(world: World) -> None:
    world.write_prompt(OK)
    assert go(world) == 0
    assert len(world.calls()) == 1


def test_a_brief_that_is_not_utf8_never_starts_codex(world: World) -> None:
    path = world.write_prompt(OK)
    path.write_bytes(OK.encode() + b"\xff\xfe broken\n")
    assert go(world) == 2
    assert world.calls() == []


def test_a_repository_on_the_opt_out_list_gets_no_opt_out_for_the_wrapper(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_tracked_agents(world.home / ".config" / "safo" / "agents.yaml", exempt_repos=("owner/free",))
    remote = "https://github.com/owner/free.git"
    git(world.worktree, "remote", "add", "origin", remote)
    monkeypatch.chdir(world.worktree)
    world.write_prompt("local-llm: n/a - code implementation\nresearch: n/a - repo only\nReview it.\n")
    assert go(world) == 2
    assert world.calls() == []


def test_a_missing_agents_file_refuses_and_never_starts_codex(world: World) -> None:
    (world.home / ".config" / "safo" / "agents.yaml").unlink()
    world.write_prompt(OK)
    assert go(world) == 2
    assert world.calls() == []
