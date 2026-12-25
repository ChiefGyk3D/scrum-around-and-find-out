# SPDX-License-Identifier: Apache-2.0
"""The dispatch check inside safo-codex-run (#1102): the caller's PATH never picks the `gh` that answers the issue
lookup, and the run's own model is what the check is given."""

from __future__ import annotations

from pathlib import Path

import pytest

from codexrundata import World, make_world
from safo import codexrun, dispatchcheck
from safo.context import LocalContext
from safo.tracking import Resolver
from test_dispatch_check import write_tracked_agents

OK = "issue: owner/repo#7\nlocal-llm: n/a - code implementation\nresearch: n/a - repo only\nReview it.\n"


def conf(w: World) -> Path:
    return w.home / ".config" / "safo" / "agents.yaml"


@pytest.fixture
def world(tmp_path: Path) -> World:
    w = make_world(tmp_path)
    write_tracked_agents(conf(w))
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


def test_the_issue_lookup_never_sees_the_callers_path(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_gh = world.bin / "gh"
    fake_gh.write_text(f"#!/bin/sh\ntouch {world.bin}/gh-ran\necho open\n")
    fake_gh.chmod(0o755)
    seen: list[tuple[str, str | None]] = []

    def resolver(ctx: LocalContext) -> Resolver:
        seen.append((ctx.env["PATH"], ctx.which("gh")))
        return lambda ref: "open"

    monkeypatch.setattr(dispatchcheck, "make_resolver", resolver)
    world.write_prompt(OK)
    assert go(world) == 0  # the caller's PATH starts with the fake gh's folder
    assert world.env["PATH"].startswith(str(world.bin))
    assert [path for path, _ in seen] == [codexrun.SAFE_PATH]
    assert all(found is None or not found.startswith(str(world.bin)) for _, found in seen)
    assert not (world.bin / "gh-ran").exists()


def test_a_gated_run_model_is_refused(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dispatchcheck, "make_resolver", lambda ctx: lambda ref: "open")
    write_tracked_agents(conf(world), no_codex_model=True, extra_codex_model=codexrun.GENERAL_MODEL, gated=True)
    world.write_prompt(OK)
    assert go(world) == 2
    assert world.calls() == []


def test_a_run_model_no_agent_names_is_refused(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dispatchcheck, "make_resolver", lambda ctx: lambda ref: "open")
    write_tracked_agents(conf(world), no_codex_model=True)
    world.write_prompt(OK)
    assert go(world) == 2
    assert world.calls() == []
