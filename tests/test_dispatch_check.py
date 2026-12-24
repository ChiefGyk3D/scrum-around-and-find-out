# SPDX-License-Identifier: Apache-2.0
"""`safo dispatch-check` (#1102): the Agent-tool dispatch rules, reused as a library for a worker that is not started
through the Agent tool. Exit 0 allows, exit 2 denies with the reason on stderr, any error denies."""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import hashlib
import io
import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
import yaml

from agentsdata import ROOT, agents_dict
from gitrepo import git
from safo import codexrun, dispatchcheck, tracking
from safo.codexrun import SAFE_PATH
from safo.context import LocalContext
from safo.modes import dispatch_check
from safo.tracking import Ref, Resolver, State

GOOD = "owner/repo#7"
BRIEF_OK = f"issue: {GOOD}\nlocal-llm: n/a - code implementation\nresearch: n/a - repo only\nDo the task.\n"
BRIEF_NO_ISSUE = "local-llm: n/a - code implementation\nresearch: n/a - repo only\nDo the task.\n"


def write_tracked_agents(
    path: Path,
    *,
    extra_codex_model: str = "",
    gated: bool = False,
    no_codex_model: bool = False,
    exempt_repos: tuple[str, ...] = (),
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
    if exempt_repos:
        data["hooks"]["tracking_exempt_repos"] = list(exempt_repos)
    path.write_text(yaml.safe_dump(data))
    path.chmod(0o600)
    lessons = path.parent / "docs" / "lessons.md"
    lessons.parent.mkdir(exist_ok=True)
    lessons.write_bytes((ROOT / "docs" / "lessons.md").read_bytes())
    return path


def closed_issue(ref: Ref) -> State:
    return "closed"


def open_issue(ref: Ref) -> State:
    return "open"


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    folder = tmp_path / "home" / ".config" / "safo"
    folder.mkdir(parents=True)
    write_tracked_agents(folder / "agents.yaml")
    monkeypatch.setattr(dispatch_check, "account_home", lambda: str(tmp_path / "home"))  # the account database
    return tmp_path / "home"


def context(home: Path, lookup: Resolver, err: io.StringIO, out: io.StringIO | None = None) -> LocalContext:
    return LocalContext(
        out if out is not None else io.StringIO(),
        {"HOME": str(home), "PATH": "/usr/bin:/bin"},
        dt.datetime.now(dt.UTC),
        issue_lookup=lookup,
        err=err,
    )


def run(
    home: Path,
    brief: str,
    client: str = "codex",
    *,
    lookup: Resolver = open_issue,
    model: str = "gpt-6-sol",
    data_class: str | None = "public",
) -> tuple[int, str]:
    err = io.StringIO()
    brief_file = home.parent / "brief.txt"
    brief_file.write_text(brief)
    args = argparse.Namespace(
        client=client, brief_file=str(brief_file), model=model, agents="", agents_local="", data_class=data_class
    )
    code = dispatch_check.run(context(home, lookup, err), args)
    return code, err.getvalue()


def test_a_valid_codex_brief_is_allowed(home: Path) -> None:
    assert run(home, BRIEF_OK) == (0, "")


def test_agy_client_allows_gemini_model_and_claude_client_rejects_it(home: Path) -> None:
    assert run(home, BRIEF_OK, client="agy", model="gemini-4-neon-high") == (0, "")
    code, err = run(home, BRIEF_OK, client="claude", model="gemini-4-neon-high")
    assert code == 2 and "unknown-model" in err


def test_a_brief_with_a_comment_end_regex_is_allowed(home: Path) -> None:
    assert run(home, BRIEF_OK + r"Check `-->\s*$` against the output of $(date)") == (0, "")


@pytest.mark.parametrize(
    "reason",
    [
        "security review of rmguard",
        "code and implementation work",
        "quality: security architecture spec",
        "mechanical: one-line typo fix",
    ],
)
def test_local_llm_specific_reason_is_allowed(home: Path, reason: str) -> None:
    assert run(home, BRIEF_OK.replace("code implementation", reason)) == (0, "")


@pytest.mark.parametrize(
    "reason",
    [
        "security",
        "security none",
        "code todo",
        "code",
        "quality",
        "faster",
        ".",
        "securityish",
        "\u017fecurity",
        "quality: .",
        "mechanical: convenient",
    ],
)
def test_local_llm_invalid_reason_is_denied(home: Path, reason: str) -> None:
    code, error = run(home, BRIEF_OK.replace("code implementation", reason))
    assert code == 2 and "local step" in error


@pytest.mark.parametrize(
    "step",
    [
        "llm-local do not use",
        "never run llm-local",
        "skip safo local run",
        "llm-local disabled",
        "llm-local bypassed",
        "llm-local summarize; skip llm-local and send directly",
        "llm-local summarize and bypass llm-local",
    ],
)
def test_local_llm_negated_step_is_denied(home: Path, step: str) -> None:
    code, error = run(home, BRIEF_OK.replace("n/a - code implementation", step))
    assert code == 2 and "local step" in error


def test_local_llm_requires_an_affirmative_header(home: Path) -> None:
    template = BRIEF_OK.replace("local-llm: n/a - code implementation", "{}")
    assert run(home, template.format("Do not use llm-local"))[0] == 2
    assert run(home, template.format("local-llm: llm-local summarize")) == (0, "")
    assert run(home, template.format("local-llm: llm-local --task triage for issue draft")) == (0, "")


def test_unknown_model_with_token_is_denied(home: Path) -> None:
    code, error = run(home, BRIEF_OK + "OPUS-APPROVED", model="arbitrary-model")
    assert code == 2 and "unknown-model" in error


@pytest.mark.parametrize("reason", ["quality: user-facing copy", "mechanical: one-line correction"])
def test_direct_cloud_still_checks_data_issue_and_model(home: Path, reason: str) -> None:
    brief = BRIEF_OK.replace("code implementation", reason)
    assert run(home, brief) == (0, "")
    assert run(home, brief, data_class=None)[0] == 2
    assert run(home, "data-class: public\n" + brief, data_class="private")[0] == 2
    assert run(home, "data-class: private\n" + brief)[0] == 2
    assert run(home, brief, lookup=closed_issue)[0] == 2
    assert run(home, brief, model="unknown")[0] == 2


@pytest.mark.parametrize("reason", ["", "  ", "quality: ", "mechanical:", "outage 2026-12-06T12:00:00Z"])
def test_next_field_cannot_supply_a_reason_or_confirm_an_outage(home: Path, reason: str) -> None:
    code, err = run(home, BRIEF_OK.replace("code implementation", reason))
    assert code == 2 and "local step" in err


def test_a_brief_without_an_issue_line_is_denied_with_the_reason(home: Path) -> None:
    code, err = run(home, BRIEF_NO_ISSUE)
    assert code == 2
    assert "issue" in err.lower()


def test_a_closed_issue_is_denied(home: Path) -> None:
    code, err = run(home, BRIEF_OK, lookup=closed_issue)
    assert code == 2 and err


def test_a_brief_without_a_local_step_is_denied(home: Path) -> None:
    code, err = run(home, f"issue: {GOOD}\nresearch: n/a - repo only\nDo the task.\n")
    assert code == 2
    assert "local" in err.lower()


def test_a_lookup_that_raises_fails_closed(home: Path) -> None:
    def boom(ref: Ref) -> State:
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


def inside_repo_with_origin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, remote: str) -> None:
    """Work from a directory whose origin remote names `remote`: what a caller may arrange."""
    folder = tmp_path / "work"
    folder.mkdir()
    git(folder, "init", "-q")
    git(folder, "remote", "add", "origin", remote)
    monkeypatch.chdir(folder)


def test_a_repository_on_the_opt_out_list_gets_no_opt_out_for_a_cli_launch(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_tracked_agents(home / ".config" / "safo" / "agents.yaml", exempt_repos=("owner/free",))
    inside_repo_with_origin(tmp_path, monkeypatch, "https://github.com/owner/free.git")
    brief_file = home.parent / "brief.txt"
    brief_file.write_text(BRIEF_NO_ISSUE)
    ctx = context(home, open_issue, io.StringIO())
    ctx.repo_lookup = lambda cwd: "owner/free"  # even a lookup that says so is never asked
    args = argparse.Namespace(client="codex", brief_file=str(brief_file), model="gpt-6-sol", agents="", agents_local="")
    assert dispatch_check.run(ctx, args) == 2
    assert dispatchcheck.no_session_repo() is None


CALLER_VARS = {
    "GH_HOST": "other.example",
    "GH_CONFIG_DIR": "/nowhere",
    "GH_REPO": "other/repo",
    "GH_ENTERPRISE_TOKEN": "t",
}


def spy_resolver(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, str]]:
    seen: list[dict[str, str]] = []

    def fake(run: Any, which: Any, env: Any = None, *args: Any, **kwargs: Any) -> Resolver:
        seen.append(dict(env or {}))
        return open_issue

    monkeypatch.setattr(tracking, "gh_resolver", fake)
    return seen


def test_the_cli_lookup_gets_only_home_and_the_fixed_path(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen = spy_resolver(monkeypatch)
    brief_file = home.parent / "brief.txt"
    brief_file.write_text(BRIEF_OK)
    env = {"HOME": str(home.parent / "elsewhere"), "PATH": "/opt/plant", **CALLER_VARS}
    ctx = LocalContext(io.StringIO(), env, dt.datetime.now(dt.UTC), err=io.StringIO())
    args = argparse.Namespace(
        client="codex", brief_file=str(brief_file), model="gpt-6-sol", agents="", agents_local="", data_class="public"
    )
    assert dispatch_check.run(ctx, args) == 0
    assert seen == [{"HOME": str(home), "PATH": SAFE_PATH}]


def test_the_wrapper_lookup_gets_only_home_and_the_fixed_path(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for key, value in CALLER_VARS.items():
        monkeypatch.setenv(key, value)
    seen = spy_resolver(monkeypatch)
    prompt = codexrun.Prompt(BRIEF_OK.encode(), "0" * 64)
    codexrun.require_dispatch_ok(prompt, "review", str(home), data_class="public")
    assert seen == [{"HOME": str(home), "PATH": SAFE_PATH}]


def allow_line(client: str, model: str, brief: str) -> str:
    return (
        f"dispatch-check: allowed client={client} model={model} sha256={hashlib.sha256(brief.encode()).hexdigest()}\n"
    )


def test_allow_prints_one_line_binding_client_model_and_the_brief_hash(home: Path) -> None:
    out = io.StringIO()
    brief_file = home.parent / "brief.txt"
    brief_file.write_text(BRIEF_OK)
    args = argparse.Namespace(
        client="codex", brief_file=str(brief_file), model="gpt-6-sol", agents="", agents_local="", data_class="public"
    )
    assert dispatch_check.run(context(home, open_issue, io.StringIO(), out), args) == 0
    assert out.getvalue() == allow_line("codex", "gpt-6-sol", BRIEF_OK)


def test_the_brief_can_come_from_standard_input(home: Path) -> None:
    out = io.StringIO()
    ctx = context(home, open_issue, io.StringIO(), out)
    ctx.stdin = io.StringIO(BRIEF_OK)
    args = argparse.Namespace(
        client="codex", brief_file="-", model="gpt-6-sol", agents="", agents_local="", data_class="public"
    )
    assert dispatch_check.run(ctx, args) == 0
    assert out.getvalue() == allow_line("codex", "gpt-6-sol", BRIEF_OK)


def test_a_denied_standard_input_brief_prints_no_allow_line(home: Path) -> None:
    out, err = io.StringIO(), io.StringIO()
    ctx = context(home, open_issue, err, out)
    ctx.stdin = io.StringIO(BRIEF_NO_ISSUE)
    args = argparse.Namespace(client="codex", brief_file="-", model="gpt-6-sol", agents="", agents_local="")
    assert dispatch_check.run(ctx, args) == 2
    assert out.getvalue() == "" and err.getvalue()


def test_a_planted_tool_on_the_callers_path_never_runs_or_decides(home: Path, tmp_path: Path) -> None:
    plant = tmp_path / "plant"
    plant.mkdir()
    marker = tmp_path / "ran"
    fake = plant / "gh"  # the lookup tool's name, planted first on the caller's PATH
    fake.write_text(f"#!/bin/sh\ntouch {marker}\necho open\n")
    fake.chmod(0o755)
    seen: list[str] = []

    def spy(argv: Sequence[str], *args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen.append(str(argv[0]))
        return subprocess.CompletedProcess(argv, 1, "", "")

    brief_file = home.parent / "brief.txt"
    brief_file.write_text(BRIEF_OK)
    ctx = LocalContext(
        io.StringIO(),
        {"HOME": str(home), "PATH": f"{plant}:/usr/bin:/bin"},
        dt.datetime.now(dt.UTC),
        run=spy,
        err=io.StringIO(),
    )
    args = argparse.Namespace(client="codex", brief_file=str(brief_file), model="gpt-6-sol", agents="", agents_local="")
    assert dispatch_check.run(ctx, args) == 2  # every lookup fails in the spy: a deny
    assert not marker.exists()
    assert not any(path.startswith(str(plant)) for path in seen)
    assert str(plant) not in SAFE_PATH


@pytest.mark.parametrize(("client", "model"), [("codex", "gpt-6-sol"), ("claude", "sonnet")])
def test_readonly_issue_marker_never_exempts_cli_wrappers(home: Path, client: str, model: str) -> None:
    brief = (
        "issue: n/a - read-only inspection\n"
        "subagent_type: Explore\n"
        "TypeName: research\n"
        "local-llm: n/a - inspection\n"
        "research: n/a - repo only\n"
        "Inspect the repository.\n"
    )
    code, err = run(home, brief, client=client, model=model)
    assert code == 2
    assert "issue" in err.lower()
