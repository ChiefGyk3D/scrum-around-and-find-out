# SPDX-License-Identifier: Apache-2.0
"""Review gate schema and Daybreak receipt, Git, CLI and hook boundaries."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import pytest

from profiledata import LESSON, OTHER_LESSON, doc, need, prof, profile, rejects
from safo import bounded
from safo import review_gate as gate
from safo.agentsfile import parse_agents


@pytest.fixture(autouse=True)
def mapped_ancestor_owner(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Model only root-mapped ancestors (uid 65534) of pytest scratch in user-namespace sandboxes."""
    mapped = {(info.st_dev, info.st_ino) for parent in tmp_path.parents if (info := parent.stat()).st_uid == 65534}
    if not mapped:
        return
    real_stat = os.fstat

    def host_stat(fd: int) -> os.stat_result:
        info = real_stat(fd)
        if (info.st_dev, info.st_ino) in mapped:
            fields = list(info)
            fields[stat.ST_UID] = 0
            return os.stat_result(fields)
        return info

    monkeypatch.setattr(os, "fstat", host_stat)


def gated(gate: Any) -> dict[str, Any]:
    d = doc()
    profile(d, "copilot")["review_gate"] = gate
    return d


def good() -> dict[str, Any]:
    return {
        "required": True,
        "reviewer_differs": True,
        "checks": [
            {"code": "test_vs_behaviour", "evidence": OTHER_LESSON},
            {"code": "workflow_permissions", "evidence": LESSON},
        ],
    }


def test_a_well_formed_gate_loads_with_its_checks_in_order() -> None:
    gate = need(prof(parse_agents(gated(good())), "copilot").review_gate)
    assert (gate.required, gate.reviewer_differs) == (True, True)
    assert [(c.code, c.evidence.raw) for c in gate.checks] == [
        ("test_vs_behaviour", OTHER_LESSON),
        ("workflow_permissions", LESSON),
    ]


def test_every_check_is_an_object_with_a_code_and_its_own_evidence() -> None:
    g = good()
    g["checks"][0].pop("evidence")
    rejects(gated(g), r"review_gate\.checks\[0\]\.evidence: required")
    g = good()
    g["checks"][1].pop("code")
    rejects(gated(g), r"review_gate\.checks\[1\]\.code: required")
    g = good()
    g["checks"][0]["evidence"] = "config:/agents/ollama/endpoints/0/think"
    rejects(gated(g), r"review_gate\.checks\[0\]\.evidence: a config pointer cannot support")
    g = good()
    g["checks"][0]["evidence"] = "nonsense"
    rejects(gated(g), r"review_gate\.checks\[0\]\.evidence")
    g = good()
    g["checks"][0]["note"] = "x"
    rejects(gated(g), r"review_gate\.checks\[0\]\.note: unknown key")


def test_a_bare_string_check_is_refused() -> None:
    g = good()
    g["checks"] = ["test_vs_behaviour"]
    rejects(gated(g), r"review_gate\.checks\[0\]: expected a mapping")
    g["checks"] = "test_vs_behaviour"
    rejects(gated(g), r"review_gate\.checks: expected a list")


def test_an_unknown_or_duplicate_code_is_refused() -> None:
    g = good()
    g["checks"][0]["code"] = "vibes"
    rejects(gated(g), r"review_gate\.checks\[0\]\.code: 'vibes' is not one of test_vs_behaviour, workflow_permissions")
    g = good()
    g["checks"][1]["code"] = "test_vs_behaviour"
    rejects(gated(g), r"review_gate\.checks\[1\]\.code: duplicate of checks\[0\]")


@pytest.mark.parametrize("key", ["required", "reviewer_differs"])
@pytest.mark.parametrize("value", [False, "true", 1, None])
def test_required_and_reviewer_differs_must_be_literally_true(key: str, value: Any) -> None:
    g = good()
    g[key] = value
    rejects(gated(g), rf"review_gate\.{key}: expected true")


@pytest.mark.parametrize("key", ["required", "reviewer_differs", "checks"])
def test_all_three_keys_are_required_and_nothing_else_is_allowed(key: str) -> None:
    g = good()
    del g[key]
    rejects(gated(g), rf"review_gate\.{key}: required")
    g = good()
    g["profile_evidence"] = [LESSON]
    rejects(gated(g), r"review_gate\.profile_evidence: unknown key")


def test_a_gate_must_be_a_mapping_and_checks_are_capped() -> None:
    rejects(gated(["required"]), r"review_gate: expected a mapping")
    g = good()
    g["checks"] = [{"code": "test_vs_behaviour", "evidence": LESSON}] * 3
    rejects(gated(g), r"review_gate\.checks\[1\]\.code: duplicate")


def test_a_gate_is_only_for_a_gated_kind() -> None:
    d = doc()
    profile(d, "codex")["review_gate"] = good()
    rejects(d, r"agents\.codex\.profile\.review_gate: only copilot has a review gate")


def test_a_model_layer_cannot_override_the_harness_gate() -> None:
    d = gated(good())
    profile(d, "copilot")["status"] = "profiled"
    profile(d, "copilot")["do"] = [{"text": "Give it small single-repo pull requests.", "evidence": LESSON}]
    profile(d, "copilot")["models"] = {"gpt-x": {"status": "unmeasured", "review_gate": good()}}
    rejects(d, r"models\.gpt-x\.review_gate: unknown key")


TABLE = "| id | severity | disposition |\n| --- | --- | --- |\n"
END = "COVERED: F1 S1 O1 L1 P1 B1 E1 K1 T1 D1 G1 X1\nNOT COVERED: none\nStop rule: S1\n"
CLEAN = TABLE + "| None | - | - |\n" + END


@pytest.mark.parametrize("rule", ["S1", "S2"])
def test_clean(rule: str) -> None:
    result = gate.parse_daybreak_report(CLEAN.replace("Stop rule: S1", "Stop rule: " + rule))
    assert result["stop_rule"] == rule
    assert sum(result["open_findings"].values()) == 0


@pytest.mark.parametrize(
    "report",
    [
        CLEAN.replace("Stop rule: S1", "Stop rule: CONTINUE"),
        CLEAN.replace("Stop rule: S1", "Stop rule: S3"),
        TABLE + "| f1 | Critical | FIX |\n" + END,
        TABLE + "| f1 | **High** | ACCEPT-RESIDUAL |\n" + END,
        CLEAN.replace("none", "paths"),
        CLEAN.replace("none", "\n- paths"),
        END,
        CLEAN + "Stop rule: S1",
        CLEAN.replace("NOT COVERED: none\n", ""),
        TABLE + "| f1 | Unknown | FIX |\n" + END,
    ],
)
def test_refused_report(report: str) -> None:
    with pytest.raises(ValueError):
        gate.parse_daybreak_report(report)


def test_open_counts() -> None:
    report = gate.parse_daybreak_report(
        TABLE.replace("disposition", "status")
        + "| f1 | Low | open |\n| f2 | Medium | open |\n| f3 | High | fixed |\n"
        + END.replace("Stop rule: S1", "Stop rule: S2")
    )
    assert report["open_findings"] == dict(Critical=0, High=0, Medium=1, Low=1)


def git(repo: Path, *args: str) -> str:
    return subprocess.run(  # noqa: S603
        [
            "/usr/bin/git",
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "commit.gpgsign=false",
            *args,
        ],
        cwd=repo,
        env={"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull},
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    ).stdout.strip()


def commit(repo: Path, name: str) -> None:
    path = repo / name
    path.parent.mkdir(exist_ok=True, parents=True)
    path.write_text("change\n")
    git(repo, "add", "--", name)
    git(repo, "commit", "-qm", "change")


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "work tree"
    root.mkdir()
    git(root, "init", "-q", "-b", "topic")
    commit(root, "base.md")
    git(root, "update-ref", "refs/remotes/origin/main", "HEAD")
    git(root, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
    monkeypatch.setenv("SAFO_REVIEW_RECEIPTS_DIR", str(tmp_path / "receipts"))
    ledger = tmp_path / "ledger"
    ledger.write_text(json.dumps({"run": "r1", "class": "security", "exit": 0, "out": str(tmp_path / "report")}))
    monkeypatch.setenv("SAFO_CODEX_RUNS_LEDGER", str(ledger))
    bind_report(root)
    return root


def bind_report(repo: Path, label: str = "Reviewed-Commit", *, frameworks_line: str | None = None) -> Path:
    from safo import frameworks

    ref = "HEAD^{tree}" if label.endswith("Tree") else "HEAD"
    report = repo.parent / "report"
    if frameworks_line is None:
        try:
            state = gate.inspect_worktree(repo)
            changed = state["changed_files"]
            req = frameworks.required_frameworks(changed) if changed and not state["docs_only"] else ("CIA",)
        except (ValueError, OSError):
            req = ("CIA",)
        frameworks_line = "FRAMEWORKS_COVERED: " + ", ".join(req)
    prefix = f"{label}: {git(repo, 'rev-parse', ref)}\n"
    if frameworks_line:
        prefix += frameworks_line + "\n"
    report.write_text(prefix + CLEAN)
    ledger = repo.parent / "ledger"
    if ledger.exists():
        row = bounded.loads(ledger.read_bytes())
        if isinstance(row, dict):
            row["reviewed_commit"] = git(repo, "rev-parse", "HEAD")
            ledger.write_text(json.dumps(row))
    return report


def event(repo: Path, command: str = "gh pr create") -> dict[str, Any]:
    return {"tool_name": "Bash", "cwd": str(repo), "tool_input": {"command": command}}


def decision(repo: Path, command: str = "gh pr create") -> str:
    result = gate.evaluate_hook_event(event(repo, command))
    assert result
    specific = result["hookSpecificOutput"]
    if specific["permissionDecision"] == "deny":
        assert "safo-codex-run --class security" in specific["permissionDecisionReason"]
        assert "safo-review-gate record" in specific["permissionDecisionReason"]
    return str(specific["permissionDecision"])


@pytest.mark.parametrize("path", ["note.md", "docs/topic.txt", "a\nb.md"])
def test_docs(repo: Path, path: str) -> None:
    commit(repo, path)
    assert decision(repo) == "allow"


@pytest.mark.parametrize(
    "path",
    [
        "src/a.md",
        "scripts/b.txt",
        "tools/t.md",
        ".github/a.md",
        ".agents/rule.md",
        "packages/app/.claude/rules/review.md",
        "AGENTS.md",
        "nested/AGENTS.md",
        "CLAUDE.md",
        "GEMINI.md",
        "SKILL.md",
        "tests/a.txt",
        "pyproject.toml",
    ],
)
def test_code(repo: Path, path: str) -> None:
    commit(repo, path)
    assert decision(repo) == "deny"


@pytest.mark.parametrize(
    "command",
    [
        "gh pr create",
        "gh pr create --title 'a && b | c; d & e'",
        "/usr/bin/gh pr create",
    ],
)
def test_commands(repo: Path, command: str) -> None:
    commit(repo, "app.py")
    bind_report(repo)
    assert decision(repo, command) == "deny"
    gate.record_receipt(repo, repo.parent / "report")
    assert decision(repo, command) == "allow"


@pytest.mark.parametrize(
    "command",
    [
        "gh api repos/o/r/commits?per_page=5",
        "timeout 10 gh api repos/o/r/commits?per_page=5 --jq '.[].sha'",
        "gh api repos/ChiefGyk3D/scrum-around-and-find-out/pulls/1171/comments",
        "gh api repos/a/post-find/pulls -H 'X-Note: -f text'",
        "timeout 10 gh api repos/a/post-find/pulls",
        "gh api repos/a/post/pulls",
        "xargs gh api repos/a/post-find/pulls",
        "xargs gh api repos/a/post/pulls",
        "gh api repos/ChiefGyk3D/scrum-around-and-find-out/pulls/1171/reviews",
        "gh api repos/ChiefGyk3D/scrum-around-and-find-out/pulls",
        "timeout 10 gh api repos/a/b--input--field--raw-field-XPOST-F/pulls",
        "gh pr list",
        "echo 'gh pr create'",
        "git status",
        "gh issue create",
        "env echo 'gh pr create'",
        "timeout -s TERM 10 gh pr list",
        "command gh api -X GET repos/a/b/pulls",
        "env gh api -X POST repos/a/b/issues",
    ],
)
def test_unrelated(command: str) -> None:
    assert gate.evaluate_hook_event(event(Path("/missing"), command)) is None


@pytest.mark.parametrize("prefix", ["", "timeout 10 "])
@pytest.mark.parametrize(
    "args",
    [
        "repos/o/r/commits?per_page=5 $flags",
        "repos/o/r/commits?per_page=$limit",
        "repos/o/r/commits?per_page=5 -X POST",
        "repos/o/r/commits?per_page=5 -X PATCH",
        "repos/o/r/commits?per_page=5 --method=DELETE",
        "repos/o/r/commits?per_page=5 -f x=y",
        "repos/o/r/commits?per_page=5 -F x=y",
        "repos/o/r/commits?per_page=5 --field x=y",
        "repos/o/r/commits?per_page=5 --raw-field x=y",
        "repos/o/r/commits?per_page=5 --input body",
        "repos/o/r/commits?per_page=5 --jq $filter",
        "repos/o/r/commits?per_page=5 --jq=$filter",
        "repos/o/r/graphql?per_page=5",
        "repos/o/r/pulls?per_page=5 -X POST",
        "repos/o/r/pulls?state=open*",
        "repos/o/r/../pulls?state=open",
        "repos/o/r/%2e%2e/pulls?state=open",
        "repos/o/r/pulls?state=open --unknown-flag",
        "repos/o/r/commits?a=1 repos/o/r/pulls?b=2",
        "graphql?per_page=5 --input body",
        "repos/o/r/commits?per_page=5 --jq createPullRequest",
    ],
)
def test_ambiguous_api_query(prefix: str, args: str) -> None:
    assert decision(Path("/missing"), f"{prefix}gh api {args}") == "deny"


@pytest.mark.parametrize("prefix", ["", "timeout -k 2 10 "])
@pytest.mark.parametrize(
    "endpoint", ["repos/ChiefGyk3D/scrum-around-and-find-out/pulls", "graphql", "createPullRequest"]
)
@pytest.mark.parametrize(
    "flag",
    [
        "-X POST",
        "-XPOST",
        "--method=POST",
        "-f x=y",
        "-Fx=y",
        "'-f' x=y",
        "--field=x=y",
        "--raw-field x=y",
        "--input data",
    ],
)
def test_api_mutations(prefix: str, endpoint: str, flag: str) -> None:
    assert decision(Path("/missing"), f"{prefix}gh api {endpoint} {flag}") == "deny"


@pytest.mark.parametrize(
    "command",
    [
        "gh pr create '",
        "gh pr $verb",
        "gh $args",
        "cd $DIR && gh pr create",
        "gh pr create --head different",
        "gh pr create --repo other",
        "gh pr create --title $x",
    ],
)
def test_ambiguous(repo: Path, command: str) -> None:
    assert decision(repo, command) == "deny"


@pytest.mark.parametrize("command", ["cd '{}' && gh pr create", "gh -C '{}' pr create"])
def test_target(repo: Path, command: str) -> None:
    invocation = command.format(repo)
    assert decision(repo.parent, invocation) == "allow"
    commit(repo, "app.py")
    bind_report(repo)
    assert decision(repo.parent, invocation) == "deny"


def recorded(repo: Path) -> Path:
    commit(repo, "app.py")
    bind_report(repo)
    receipt = gate.record_receipt(repo, repo.parent / "report")
    tree = git(repo, "rev-parse", "HEAD^{tree}")
    assert receipt["tree_hash"] == tree
    assert receipt["changed_files"] == ["app.py"]
    path = repo.parent / "receipts" / (tree + ".json")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert decision(repo) == "allow"
    return path


def test_changes(repo: Path) -> None:
    recorded(repo)
    (repo / "app.py").write_text("changed")
    assert decision(repo) == "deny"
    git(repo, "add", "app.py")
    assert decision(repo) == "deny"
    with pytest.raises(ValueError):
        gate.record_receipt(repo, repo.parent / "report")
    git(repo, "commit", "-qm", "new tree")
    assert decision(repo) == "deny"


@pytest.mark.parametrize(
    "change", ["mode", "symlink", "link", "duplicate", "tree", "count", "rule", "size", "directory"]
)
def test_tampering(repo: Path, change: str) -> None:
    path = recorded(repo)
    raw = path.read_text()
    if change == "mode":
        path.chmod(0o644)
    elif change == "directory":
        path.parent.chmod(0o755)
    elif change == "symlink":
        path.symlink_to(path.rename(repo.parent / "saved"))
    elif change == "link":
        (repo.parent / "extra").hardlink_to(path)
    elif change == "duplicate":
        path.write_text('{"stop_rule":"S1",' + raw[1:])
    elif change == "size":
        path.write_text(raw + " " * 65536)
    else:
        data = bounded.loads(raw)
        if change == "tree":
            data["tree_hash"] = "0" * 40
        elif change == "count":
            data["open_findings"]["High"] = True
        else:
            data["stop_rule"] = "S3"
        path.write_text(json.dumps(data))
    assert decision(repo) == "deny"


def cli(*args: str, stdin: str = "", adapter: bool = False) -> subprocess.CompletedProcess[str]:
    command = [sys.executable, "-m", "safo.review_gate", *args]
    if adapter:
        command = [sys.executable, "-m", "safo.agyhook", "--event", "pre-tool", "--silent-allow", "--", *command]
    return subprocess.run(  # noqa: S603 - fixed module and interpreter
        command,
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")},
        capture_output=True,
        text=True,
        input=stdin,
        timeout=10,
        check=False,
    )


def test_cli(repo: Path) -> None:
    commit(repo, "app.py")
    bind_report(repo)
    args = ["--worktree", str(repo)]
    assert cli("check", *args).returncode == 2
    report = repo.parent / "report"
    record = ["record", *args, "--report", str(report)]
    report.chmod(0o666)
    assert cli(*record).returncode == 2
    report.chmod(0o600)
    assert cli(*record).returncode == 0
    result = cli("check", *args)
    assert result.returncode == 0 and bounded.loads(result.stdout)["cleared"]
    assert cli(stdin=json.dumps(event(repo, "gh pr list"))).stdout == ""
    for payload in ("{", '{"tool_input":{},"tool_input":{}}', "[]"):
        assert bounded.loads(cli("hook", stdin=payload).stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_adapter(repo: Path) -> None:
    commit(repo, "app.py")
    bind_report(repo)
    payload = json.dumps(
        {
            "hookEventName": "PreToolUse",
            "cwd": str(repo),
            "toolCall": {"name": "run_command", "args": {"CommandLine": "gh pr create", "Cwd": str(repo)}},
        }
    )
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(dir=root) as wrapper_dir:
        os.chmod(wrapper_dir, 0o700)
        wrapper = Path(wrapper_dir) / "safo-review-gate"
        wrapper.write_text(
            f"#!{sys.executable}\nfrom safo.review_gate import main\nraise SystemExit(main())\n",
            encoding="utf-8",
        )
        wrapper.chmod(0o755)
        env = {**os.environ, "PYTHONPATH": str(root / "src")}

        def run_adapter() -> dict[str, Any]:
            proc = subprocess.run(  # noqa: S603 - explicit python -m argv list, never a shell
                [sys.executable, "-m", "safo.agyhook", "--event", "pre-tool", "--silent-allow", "--", str(wrapper)],
                env=env,
                capture_output=True,
                text=True,
                input=payload,
                timeout=10,
                check=False,
            )
            assert proc.returncode == 0, proc.stderr
            data = bounded.loads(proc.stdout)
            assert isinstance(data, dict)
            return data

        assert run_adapter()["decision"] == "deny"
        gate.record_receipt(repo, repo.parent / "report")
        assert run_adapter()["decision"] == "allow"


def test_help() -> None:
    with subprocess.Popen(
        [sys.executable, "-m", "safo.review_gate", "--help"],
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")},
        stdin=subprocess.PIPE,
    ) as proc:
        assert proc.wait(timeout=3) == 0


def test_stalled_stdin_denies() -> None:
    with subprocess.Popen(
        [sys.executable, "-m", "safo.review_gate"],
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")},
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    ) as proc:
        assert proc.stdin and proc.stdout
        proc.stdin.write(b"{")
        proc.stdin.flush()
        assert proc.wait(timeout=8) == 0
        assert bounded.loads(proc.stdout.read())["hookSpecificOutput"]["permissionDecision"] == "deny"


@pytest.mark.parametrize("kind", ["oversized", "symlink", "fifo", "writable", "uncovered"])
def test_unsafe_report(repo: Path, kind: str) -> None:
    report = repo.parent / "report"
    if kind == "symlink":
        report.symlink_to(report.rename(repo.parent / "real"))
    elif kind == "fifo":
        report.unlink()
        os.mkfifo(report)
    elif kind == "writable":
        report.chmod(0o620)
    elif kind == "uncovered":
        report.write_text(report.read_text().replace("none", "files"))
    else:
        report.write_text(report.read_text().ljust(262145))
    assert cli("record", "--worktree", str(repo), "--report", str(report)).returncode == 2
    assert not (repo.parent / "receipts").exists()


def test_rename_keeps_the_source_path(repo: Path) -> None:
    commit(repo, "app.py")
    bind_report(repo)
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    git(repo, "mv", "app.py", "notes.md")
    git(repo, "commit", "-qm", "rename")
    assert decision(repo) == "deny"


def test_digest_edit(repo: Path) -> None:
    path = recorded(repo)
    data = bounded.loads(path.read_bytes())
    data["report_sha256"] = "a" * 64
    path.write_text(json.dumps(data))
    assert decision(repo) == "deny"


def test_same_tree_different_commit(repo: Path) -> None:
    recorded(repo)
    git(repo, "commit", "--allow-empty", "-qm", "new head")
    assert decision(repo) == "deny"


def test_receipt_directory_symlink(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = recorded(repo)
    link = repo.parent / "link"
    link.symlink_to(path.parent, target_is_directory=True)
    monkeypatch.setenv("SAFO_REVIEW_RECEIPTS_DIR", str(link))
    assert decision(repo) == "deny"


def test_partial_coverage() -> None:
    with pytest.raises(ValueError):
        gate.parse_daybreak_report(TABLE + "COVERED: F1\nNOT COVERED: none\nStop rule: S1\n")


def test_unrecorded_report(repo: Path) -> None:
    fake = repo.parent / "handwritten"
    fake.write_bytes((repo.parent / "report").read_bytes())
    assert cli("record", "--worktree", str(repo), "--report", str(fake)).returncode == 2


@pytest.mark.parametrize("change", ["class", "exit", "run", "report", "symlink", "missing", "duplicate", "out"])
def test_recheck_provenance(repo: Path, change: str) -> None:
    path = recorded(repo)
    assert bounded.loads(path.read_bytes())["ledger_run_id"] == "r1"
    ledger = repo.parent / "ledger"
    if change == "report":
        report = repo.parent / "report"
        report.write_text(report.read_text() + "\n")
    elif change == "symlink":
        ledger.symlink_to(ledger.rename(repo.parent / "original"))
    elif change == "missing":
        ledger.unlink()
    elif change == "duplicate":
        ledger.write_text('{"exit":1,' + ledger.read_text()[1:])
    else:
        row = bounded.loads(ledger.read_bytes())
        row[change] = 1 if change == "exit" else "other"
        if change == "out":
            copy = repo.parent / "copy"
            copy.write_bytes((repo.parent / "report").read_bytes())
            row["out"] = str(copy)
        ledger.write_text(json.dumps(row))
    assert decision(repo) == "deny"


def test_hardlinked_report(repo: Path) -> None:
    commit(repo, "app.py")
    report = bind_report(repo)
    alias = repo.parent / "alias"
    os.link(report, alias)
    for path in (report, alias):
        with pytest.raises(gate.Refusal, match="single-link evidence"):
            gate.record_receipt(repo, path)
    assert not (repo.parent / "receipts").exists()


def test_alternate_ledger(repo: Path) -> None:
    commit(repo, "app.py")
    bind_report(repo)
    report = repo.parent / "report"
    ledger = repo.parent / "alternate"
    ledger.write_text(
        json.dumps(
            {
                "run_id": "x",
                "cls": "security",
                "exit": 0,
                "out": str(report),
                "reviewed_commit": git(repo, "rev-parse", "HEAD"),
            }
        )
    )
    assert gate.record_receipt(repo, report, ledger_path=ledger)["ledger_run_id"] == "x"
    assert gate.check_worktree(repo, ledger_path=ledger)["cleared"]


@pytest.mark.parametrize("kind", ["executable", "symlink", "gitlink"])
def test_non_document_modes(repo: Path, kind: str) -> None:
    path = repo / "script.md"
    if kind == "gitlink":
        path.mkdir()
        git(repo, "update-index", "--add", "--cacheinfo", "160000", git(repo, "rev-parse", "HEAD"), path.name)
    else:
        if kind == "symlink":
            path.symlink_to("base.md")
        else:
            path.write_text("exit 0")
            path.chmod(0o755)
        git(repo, "add", path.name)
    git(repo, "commit", "-qm", "special mode")
    assert not gate.inspect_worktree(repo)["docs_only"]
    assert decision(repo) == "deny"


@pytest.mark.parametrize(
    "command",
    [
        """python3 -c 'import os; os.execvp("gh", ["gh", "pr", "create"])'""",
        """node -e 'spawn("gh", ["pr", "create"])'""",
        """ruby -e 'exec "gh", "api", "-X", "POST", "repos/a/b/pulls"'""",
        "gh api -X POST repos/a/b/pulls",
        "timeout 10 gh api -X POST repos/a/b/pulls",
        "gh api --method=POST repos/a/b/pulls",
        "gh api --method POST repos/a/b/pulls",
        "timeout 10 gh api POST repos/a/b/pulls",
        "xargs gh api repos/a/b/pulls --method=post; true",
        "xargs gh api repos/a/b/pulls -Xpost",
        "gh api -X P'OST' repos/a/b/pulls",
        "gh api graphql --input payload.json",
        "gh api graph'ql' --input payload.json",
        "gh api graphql -F query=@body.gql",
        "echo pr create | xargs gh",
        "env gh pr create --fill",
        "env FOO=1 gh pr create",
        "env FOO=1 gh pr create --fill",
        "command gh pr create",
        "nice -n 5 gh pr create",
        "timeout 10 gh pr create",
        "timeout 30 gh pr create",
        "exec gh pr create",
        "nohup gh pr create",
        "stdbuf -oL gh pr create",
        "setsid -f gh pr create",
        "timeout -s TERM 10 gh pr create",
        "exec -a custom gh pr create",
        "timeout -k 2 10 g'h' p'r' cr'eate'",
        "timeout -k 2 10 gh api --input payload.json repos/a/b/pulls",
        "env FOO=1 timeout --signal TERM 10 /usr/bin/gh api -XPOST repos/a/b/pulls",
        "nice --adjustment 5 gh api graphql -f 'query=mutation { createPullRequest(input: {}) }'",
    ],
)
def test_wrapped(repo: Path, command: str) -> None:
    commit(repo, "app.py")
    bind_report(repo)
    assert decision(repo, command) == "deny"


@pytest.mark.parametrize("flag", ["--base release", "-B release", "--base=release", "-Brelease"])
def test_explicit_base(repo: Path, flag: str) -> None:
    git(repo, "update-ref", "refs/remotes/origin/release", "HEAD")
    recorded(repo)
    command = "gh pr create " + flag
    assert decision(repo, command) == "deny"
    receipt = gate.record_receipt(repo, repo.parent / "report", base_ref="origin/release")
    assert receipt["base_ref"] == "origin/release"
    assert decision(repo, command) == "allow"
    assert decision(repo) == "deny"


def test_default_base_and_local_fallback(repo: Path) -> None:
    git(repo, "branch", "release")
    git(repo, "symbolic-ref", "--delete", "refs/remotes/origin/HEAD")
    assert decision(repo) == "deny"
    assert decision(repo, "gh pr create -B release") == "allow"
    git(repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/release")
    assert decision(repo) == "deny"
    assert decision(repo, "gh pr create --base main") == "allow"
    assert decision(repo, "gh pr create --base main -B release") == "deny"


def test_git_output_limit(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    commit(repo, "a" * 100 + ".md")
    monkeypatch.setattr(bounded, "MAX_BYTES", 80)
    with pytest.raises(gate.Refusal, match="output limit"):
        gate.inspect_worktree(repo)


def test_cli_explicit_base(repo: Path) -> None:
    git(repo, "branch", "release")
    commit(repo, "app.py")
    bind_report(repo)
    args = ["--worktree", str(repo), "--base", "release"]
    assert cli("record", *args, "--report", str(repo.parent / "report")).returncode == 0
    assert cli("check", *args).returncode == 0
    assert decision(repo, "gh pr create -B release") == "allow"
    assert decision(repo) == "deny"


@pytest.mark.parametrize("mode", [0o644, 0o755])
def test_deleted_document_mode(repo: Path, mode: int) -> None:
    path = repo / "old.md"
    path.write_text("old")
    path.chmod(mode)
    git(repo, "add", path.name)
    git(repo, "commit", "-qm", "old")
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    git(repo, "rm", "-q", path.name)
    git(repo, "commit", "-qm", "delete")
    assert gate.inspect_worktree(repo)["docs_only"] is (mode == 0o644)


def test_moved_base(repo: Path) -> None:
    git(repo, "commit", "--allow-empty", "-qm", "advance base")
    recorded(repo)
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD~1")
    assert decision(repo) == "deny"


@pytest.mark.parametrize("field,value", [("exit", False), ("exit", 1), ("class", "review"), ("status", "started")])
def test_invalid_run(repo: Path, field: str, value: object) -> None:
    ledger = repo.parent / "ledger"
    row = bounded.loads(ledger.read_bytes())
    row[field] = value
    ledger.write_text(json.dumps(row))
    with pytest.raises(gate.Refusal):
        gate.record_receipt(repo, repo.parent / "report")


@pytest.mark.parametrize(
    "command",
    [
        "echo ok; gh pr create",
        "true && gh pr create",
        "gh pr create | cat",
        "(gh pr create)",
        "env X=y gh pr create",
        "env -C . gh pr create",
        "X=y gh pr create",
        "bash -c 'gh pr create'",
        "echo $(gh pr create)",
        "git add src/payload.py && git commit -m payload && gh pr create --fill",
        "git commit || gh pr create",
        "git commit & gh pr create",
        "git commit\ngh pr create",
        "gh pr create && true",
        "cd . ; gh pr create --title '&&'",
        "git commit && gh api -X POST repos/a/b/pulls",
        "git commit && gh api graphql -f 'query=mutation { createPullRequest(input: {}) }'",
    ],
)
def test_compound_denied_even_for_docs(repo: Path, command: str) -> None:
    commit(repo, "note.md")
    assert decision(repo, command) == "deny"


def test_stale_review_cannot_be_recorded(repo: Path) -> None:
    report = bind_report(repo)
    commit(repo, "app.py")
    with pytest.raises(gate.ReviewGateError, match="Ledger commit"):
        gate.record_receipt(repo, report)
    assert cli("record", "--worktree", str(repo), "--report", str(report)).returncode == 2
    assert not (repo.parent / "receipts").exists()
    # Even if a ledger row matches HEAD, a report whose Reviewed-Commit line is stale is still refused.
    ledger = repo.parent / "ledger"
    row = bounded.loads(ledger.read_bytes())
    row["reviewed_commit"] = git(repo, "rev-parse", "HEAD")
    ledger.write_text(json.dumps(row))
    with pytest.raises(gate.ReviewGateError, match="binding"):
        gate.record_receipt(repo, report)


@pytest.mark.parametrize("label", ["Reviewed-Commit", "Commit", "Reviewed-Tree", "Tree"])
def test_report_binding(repo: Path, label: str) -> None:
    commit(repo, "app.py")
    report = bind_report(repo, label)
    ledger = repo.parent / "ledger"
    row = bounded.loads(ledger.read_bytes())
    row["reviewed_commit"] = git(repo, "rev-parse", "HEAD")
    ledger.write_text(json.dumps(row))
    gate.record_receipt(repo, report)
    assert decision(repo) == "allow"
    row["reviewed_commit"] = None
    ledger.write_text(json.dumps(row))
    assert decision(repo) == "deny"
    with pytest.raises(gate.ReviewGateError, match="Ledger commit"):
        gate.record_receipt(repo, report)
    del row["reviewed_commit"]
    ledger.write_text(json.dumps(row))
    assert decision(repo) == "deny"
    with pytest.raises(gate.ReviewGateError, match="Ledger commit"):
        gate.record_receipt(repo, report)


@pytest.mark.parametrize("var", ["GH_REPO", "GH_HOST", "GIT_DIR", "GIT_WORK_TREE", "GIT_CONFIG_NOSYSTEM", "CDPATH"])
def test_ambient_target_env_denied(repo: Path, monkeypatch: pytest.MonkeyPatch, var: str) -> None:
    recorded(repo)
    assert decision(repo) == "allow"
    monkeypatch.setenv(var, "other-owner/other-repo")
    assert decision(repo) == "deny"


@pytest.mark.parametrize("kind", ["missing", "short", "uppercase", "duplicate", "wrong-tree"])
def test_invalid_binding(repo: Path, kind: str) -> None:
    head = git(repo, "rev-parse", "HEAD")
    line = f"Reviewed-Commit: {head}\n"
    prefix = {
        "missing": "",
        "short": line[:-2] + "\n",
        "uppercase": line.upper(),
        "duplicate": line * 2,
        "wrong-tree": f"Tree: {head}\n",
    }[kind]
    report = repo.parent / "report"
    report.write_text(prefix + CLEAN)
    with pytest.raises(gate.ReviewGateError):
        gate.record_receipt(repo, report)


@pytest.mark.parametrize("kind", ["ledger-link", "ledger-dir", "receipt-dir", "ledger-mode", "broker"])
def test_protected_state(repo: Path, monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    receipt = recorded(repo)
    ledger = repo.parent / "ledger"
    if kind == "ledger-link":
        (repo.parent / "extra").hardlink_to(ledger)
    elif kind == "ledger-dir":
        ledger.parent.chmod(0o770)
    elif kind == "receipt-dir":
        receipt.parent.chmod(0o770)
    elif kind == "ledger-mode":
        ledger.chmod(0o620)
    else:
        monkeypatch.setenv("SAFO_REVIEW_GATE_BROKER", "1")
    assert decision(repo) == "deny"
    with pytest.raises(gate.ReviewGateError):
        gate.record_receipt(repo, repo.parent / "report")


def test_broker_reader_requires_root_owned_evidence(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    receipt = recorded(repo)
    receipt.parent.chmod(0o750)
    receipt.chmod(0o640)
    report = repo.parent / "report"
    ledger = repo.parent / "ledger"
    monkeypatch.setenv("SAFO_REVIEW_GATE_BROKER", "1")
    real_stat = os.fstat
    # Model broker publication without requiring root or changing real ownership.
    published = {
        (info.st_dev, info.st_ino) for path in (*receipt.parents, receipt, ledger, report) if (info := path.stat())
    }

    def broker_stat(fd: int) -> os.stat_result:
        info = real_stat(fd)
        if (info.st_dev, info.st_ino) not in published:
            return info
        fields = list(info)
        fields[stat.ST_UID] = 0
        if stat.S_ISDIR(info.st_mode):
            fields[stat.ST_MODE] = int(fields[stat.ST_MODE]) & ~0o022
        return os.stat_result(fields)

    monkeypatch.setattr(os, "fstat", broker_stat)
    assert decision(repo) == "allow"
    with pytest.raises(gate.ReviewGateError, match="read-only"):
        gate.record_receipt(repo, report)
    for path in (receipt, ledger, report):
        identity = (path.stat().st_dev, path.stat().st_ino)
        published.remove(identity)
        if os.geteuid() != 0:
            assert decision(repo) == "deny"
        published.add(identity)


@pytest.mark.parametrize(
    "head_flag",
    [
        "--head topic",
        "-H topic",
        "--head=topic",
        "-Htopic",
        "--base main --head topic --title 'Fix review gate' --body-file /tmp/body.md",
    ],
)
def test_literal_head_allowed_when_matching_branch(repo: Path, head_flag: str) -> None:
    commit(repo, "app.py")
    bind_report(repo)
    command = f"gh pr create {head_flag}"
    assert decision(repo, command) == "deny"
    gate.record_receipt(repo, repo.parent / "report")
    assert decision(repo, command) == "allow"


@pytest.mark.parametrize(
    "command",
    [
        "gh pr create --head other",
        "gh pr create -H other",
        "gh pr create --head=other",
        "gh pr create -Hother",
        "gh pr create --head owner:topic",
        "gh pr create --head refs/heads/topic",
        "gh pr create -H=topic",
        "gh pr create --head topic --head topic",
        "gh pr create --head topic -H topic",
        "gh pr create --head",
        "gh pr create --head=",
        "gh pr create -dH topic",
        "gh pr create --head-branch topic",
        "gh pr create -- --head topic",
    ],
)
def test_literal_head_mismatch_or_malformed_denied(repo: Path, command: str) -> None:
    recorded(repo)
    assert decision(repo, command) == "deny"


def test_literal_head_denied_on_detached_head(repo: Path) -> None:
    commit(repo, "app.py")
    git(repo, "checkout", "--detach", "-q")
    bind_report(repo)
    gate.record_receipt(repo, repo.parent / "report")
    assert decision(repo, "gh pr create") == "allow"
    assert decision(repo, "gh pr create --head topic") == "deny"
    assert decision(repo, "gh pr create --head HEAD") == "deny"


def test_literal_head_checked_on_docs_only(repo: Path) -> None:
    commit(repo, "note.md")
    assert decision(repo, "gh pr create --head topic") == "allow"
    assert decision(repo, "gh pr create --head other") == "deny"


def test_literal_head_unicode_branch_and_homoglyph_denied(repo: Path) -> None:
    recorded(repo)
    # Cyrillic 'o' (U+043E) homoglyph and bidi/zero-width format chars must fail closed against ASCII 'topic'.
    assert decision(repo, "gh pr create --head t\u043epic") == "deny"
    assert decision(repo, "gh pr create --head topic\u202e") == "deny"
    assert decision(repo, "gh pr create --head topic\u200b") == "deny"
    git(repo, "checkout", "-q", "-b", "\u00fcn\u00ef")
    assert decision(repo, "gh pr create --head \u00fcn\u00ef") == "allow"
    assert decision(repo, "gh pr create --head topic") == "deny"


@pytest.mark.parametrize(
    "origin_url",
    [
        "https://github.com/ChiefGyk3D/scrum-around-and-find-out.git",
        "https://github.com/ChiefGyk3D/scrum-around-and-find-out",
        "git@github.com:ChiefGyk3D/scrum-around-and-find-out.git",
        "ssh://git@github.com/ChiefGyk3D/scrum-around-and-find-out.git",
    ],
)
@pytest.mark.parametrize(
    "repo_flag",
    [
        "--repo ChiefGyk3D/scrum-around-and-find-out",
        "-R ChiefGyk3D/scrum-around-and-find-out",
        "--repo=ChiefGyk3D/scrum-around-and-find-out",
        "-RChiefGyk3D/scrum-around-and-find-out",
    ],
)
def test_literal_repo_allowed_when_matching_origin(repo: Path, origin_url: str, repo_flag: str) -> None:
    git(repo, "remote", "add", "origin", origin_url)
    commit(repo, "app.py")
    bind_report(repo)
    command = f"gh pr create --base main --head topic {repo_flag} --title 'Fix' --body-file /tmp/body.md"
    assert decision(repo, command) == "deny"
    gate.record_receipt(repo, repo.parent / "report")
    assert decision(repo, command) == "allow"


@pytest.mark.parametrize(
    "command",
    [
        "gh pr create --repo ChiefGyk3D/other-repo",
        "gh pr create -R other-owner/scrum-around-and-find-out",
        "gh pr create --repo chiefgyk3d/scrum-around-and-find-out",
        "gh pr create --repo github.com/ChiefGyk3D/scrum-around-and-find-out",
        "gh pr create --repo ChiefGyk3D/scrum-around-and-find-out.git",
        "gh pr create --repo ChiefGyk3D/..",
        "gh pr create --repo ChiefGyk3D/scrum-around-and-find-out -R ChiefGyk3D/scrum-around-and-find-out",
        "gh pr create --repo",
        "gh pr create --repo=",
        "gh pr create -R=ChiefGyk3D/scrum-around-and-find-out",
        "gh pr create -dR ChiefGyk3D/scrum-around-and-find-out",
        "gh pr create --repo-name ChiefGyk3D/scrum-around-and-find-out",
        "gh pr create -- --repo ChiefGyk3D/scrum-around-and-find-out",
        "GH_HOST=evil.example gh pr create --repo ChiefGyk3D/scrum-around-and-find-out",
    ],
)
def test_literal_repo_mismatch_or_malformed_denied(repo: Path, command: str) -> None:
    git(repo, "remote", "add", "origin", "https://github.com/ChiefGyk3D/scrum-around-and-find-out.git")
    recorded(repo)
    assert decision(repo, command) == "deny"


def test_literal_repo_denied_when_origin_missing_or_unsafe(repo: Path) -> None:
    recorded(repo)
    cmd = "gh pr create --repo ChiefGyk3D/scrum-around-and-find-out"
    assert decision(repo, cmd) == "deny"
    git(repo, "remote", "add", "origin", "https://evil.example/ChiefGyk3D/scrum-around-and-find-out.git")
    assert decision(repo, cmd) == "deny"
    git(repo, "remote", "set-url", "origin", "https://github.com/ChiefGyk3D/scrum-around-and-find-out.git")
    assert decision(repo, cmd) == "allow"
    git(repo, "config", "--add", "remote.origin.url", "https://github.com/other/repo.git")
    assert decision(repo, cmd) == "deny"
    git(repo, "config", "--unset-all", "remote.origin.url")
    git(repo, "config", "remote.origin.url", "https://github.com/ChiefGyk3D/scrum-around-and-find-out.git")
    git(repo, "config", "remote.origin.pushurl", "https://github.com/other/repo.git")
    assert decision(repo, cmd) == "deny"


def test_unset_origin_head_reports_base_branch_message(repo: Path, tmp_path: Path) -> None:
    git(repo, "symbolic-ref", "--delete", "refs/remotes/origin/HEAD")
    with pytest.raises(gate.Refusal, match="Specify the PR base explicitly"):
        gate.inspect_worktree(repo)
    non_git = tmp_path / "not-a-repo"
    non_git.mkdir()
    with pytest.raises(gate.Refusal, match="Cannot inspect Git state"):
        gate.inspect_worktree(non_git)


@pytest.mark.parametrize(
    "middle",
    [
        "None\n",
        "None.\n",
        "No findings.\n",
        "No open findings.\n",
        "| None |\n",
        "| None. |\n",
        "| No findings |\n",
        "| No findings. |\n",
        "| No open findings. |\n",
        "| **None** |\n",
        "| No findings. | | |\n",
        "| None | - | - |\n",
    ],
)
def test_empty_table_sentinels_and_placeholder_rows(repo: Path, middle: str) -> None:
    commit(repo, "app.py")
    head = git(repo, "rev-parse", "HEAD")
    report_text = (
        f"Reviewed-Commit: {head}\nFRAMEWORKS_COVERED: CIA\n\n" + TABLE + middle + "\n" + END.replace("none", "None")
    )
    parsed = gate.parse_daybreak_report(report_text, state={"head_sha": head, "tree_hash": "0" * 40})
    assert parsed["stop_rule"] == "S1"
    assert sum(parsed["open_findings"].values()) == 0
    report = repo.parent / "report"
    report.write_text(report_text)
    ledger = repo.parent / "ledger"
    row = bounded.loads(ledger.read_bytes())
    row["reviewed_commit"] = head
    ledger.write_text(json.dumps(row))
    gate.record_receipt(repo, report)
    assert decision(repo) == "allow"


@pytest.mark.parametrize(
    "report",
    [
        "High: authorization bypass remains open.\n" + CLEAN,
        "Pre-table summary note.\n" + CLEAN,
        TABLE + "**Fix verification:** R1-1 has an exploitable authorization bypass.\n" + END,
        TABLE + "**Fix verification:** R2-1 verified.\n" + END,
        TABLE + "**Class coverage:** F1..X1 CLEAR.\n" + END,
        TABLE + "F1: CLEAR checked descriptor opens.\n" + END,
        TABLE + "Table omitted: command injection in app.py:42.\n" + END,
        TABLE + "- f1: path traversal in review_gate.py:90\n" + END,
        TABLE + "f1: command injection in app.py:42\n" + END,
        TABLE + "R1-1: broken authorization check\n" + END,
        TABLE + "| f1 | Low | open |\nNone\n" + END,
        TABLE + "None\n| f1 | High | FIX |\n" + END,
        TABLE + "None\nNone\n" + END,
        "| id | severity | disposition |\nNone\n| --- | --- | --- |\n" + END,
        "| id | severity | disposition |\n| None |\n| --- | --- | --- |\n" + END,
        TABLE + "| High |\n" + END,
        TABLE + "| None | Critical |\n" + END,
        TABLE + "| None |\n| None |\n" + END,
        TABLE + "| None |\n| f1 | Low | open |\n" + END,
        TABLE + "| f1 | Low | open |\n| None |\n" + END,
        TABLE + "None | extra\n" + END,
        TABLE + END + "None\n",
        TABLE + END + "**Fix verification:** trailing line\n",
        TABLE + "| f1 | None | FIX |\n" + END,
        TABLE + "| | | |\n" + END,
        TABLE + "| No findings. | High | FIX |\n" + END,
        TABLE + "| No findings. | | |\n| No findings. | | |\n" + END,
        TABLE + "| No findings. | | |\n| f1 | Low | open |\n" + END,
    ],
)
def test_prose_and_sentinel_bypasses_refused(report: str) -> None:
    with pytest.raises(gate.Refusal):
        gate.parse_daybreak_report(report)


def test_stage2_missing_frameworks_covered_is_refused(repo: Path) -> None:
    commit(repo, "app.py")
    report = bind_report(repo, frameworks_line="")
    with pytest.raises(gate.Refusal, match="Framework coverage check failed"):
        gate.record_receipt(repo, report)
    assert decision(repo) == "deny"


def test_stage2_agentic_diff_requires_owasp_agentic_and_valid_asi_ids(repo: Path) -> None:
    commit(repo, "src/safo/hooks.py")
    head = git(repo, "rev-parse", "HEAD")
    ledger = repo.parent / "ledger"
    row = bounded.loads(ledger.read_bytes())
    row["reviewed_commit"] = head
    ledger.write_text(json.dumps(row))
    report = repo.parent / "report"

    # Missing OWASP_AGENTIC in FRAMEWORKS_COVERED is refused on hook/agent diffs.
    report.write_text(f"Reviewed-Commit: {head}\nFRAMEWORKS_COVERED: CIA, STRIDE, MITRE_ATTACK\n" + CLEAN)
    with pytest.raises(gate.Refusal, match="OWASP_AGENTIC"):
        gate.record_receipt(repo, report)

    # Finding row missing an ASI ID is refused.
    report.write_text(
        f"Reviewed-Commit: {head}\n"
        "FRAMEWORKS_COVERED: CIA, STRIDE, MITRE_ATTACK, OWASP_AGENTIC\n"
        "| id | severity | CIA | STRIDE | MITRE_ATTACK | OWASP_AGENTIC | status | finding |\n"
        "| --- | --- | --- | --- | --- | --- | --- | --- |\n"
        "| f1 | Low | Integrity | Tampering | T1195.002 | missing | open | Untrusted hook input |\n" + END
    )
    with pytest.raises(gate.Refusal, match="OWASP_AGENTIC"):
        gate.record_receipt(repo, report)

    # Malformed ASI99 citation is refused.
    report.write_text(
        f"Reviewed-Commit: {head}\n"
        "FRAMEWORKS_COVERED: CIA, STRIDE, MITRE_ATTACK, OWASP_AGENTIC\n"
        "| id | severity | CIA | STRIDE | MITRE_ATTACK | OWASP_AGENTIC | status | finding |\n"
        "| --- | --- | --- | --- | --- | --- | --- | --- |\n"
        "| f1 | Low | Integrity | Tampering | T1195.002 | ASI99 | open | Untrusted hook input |\n" + END
    )
    with pytest.raises(gate.Refusal, match="malformed"):
        gate.record_receipt(repo, report)

    # Valid OWASP_AGENTIC citation (ASI02) succeeds and records required_frameworks.
    report.write_text(
        f"Reviewed-Commit: {head}\n"
        "FRAMEWORKS_COVERED: CIA, STRIDE, MITRE_ATTACK, OWASP_AGENTIC\n"
        "| id | severity | CIA | STRIDE | MITRE_ATTACK | OWASP_AGENTIC | status | finding |\n"
        "| --- | --- | --- | --- | --- | --- | --- | --- |\n"
        "| f1 | Low | Integrity | Tampering | T1195.002 | ASI02 | open | Untrusted hook input bypasses tool check |\n"
        + END
    )
    receipt = gate.record_receipt(repo, report)
    assert "OWASP_AGENTIC" in receipt["required_frameworks"]
    assert decision(repo) == "allow"

    # Tampering with required_frameworks in the saved receipt is rejected.
    receipt_path = repo.parent / "receipts" / (receipt["tree_hash"] + ".json")
    tampered = bounded.loads(receipt_path.read_bytes())
    tampered["required_frameworks"] = ["CIA"]
    receipt_path.write_text(json.dumps(tampered))
    assert decision(repo) == "deny"


def test_stage2_prompt_cli_emits_required_frameworks_including_owasp_agentic(repo: Path) -> None:
    commit(repo, "mcp/server.py")
    result = cli("prompt", "--worktree", str(repo))
    assert result.returncode == 0
    data = bounded.loads(result.stdout)
    assert data["docs_only"] is False
    assert "OWASP_AGENTIC" in data["required_frameworks"]
    assert "ASI(?:0[1-9]|10)" in data["prompt"]


def test_s1_refuses_open_medium_while_fixed_medium_and_s2_pass() -> None:
    open_med = TABLE.replace("disposition", "status") + "| f1 | Medium | open |\n" + END
    with pytest.raises(gate.Refusal):
        gate.parse_daybreak_report(open_med)
    fixed_med = TABLE.replace("disposition", "status") + "| f1 | Medium | fixed |\n" + END
    assert gate.parse_daybreak_report(fixed_med)["open_findings"]["Medium"] == 0
    s2_med = open_med.replace("Stop rule: S1", "Stop rule: S2")
    assert gate.parse_daybreak_report(s2_med)["open_findings"]["Medium"] == 1


# -- SAFO #1338: actionable diagnostics, Daybreak contract, and wrapper boundary -----------------------------------


_PENGUIN_383_VERDICT_CLEAR = (
    "Verdict: CLEAR\n"
    "\n"
    "I found no remaining Critical, High, or Medium security defects in the 12-file diff from "
    "`3642316` to `cbb8963`. The GitHub comparison matches the supplied patch. The stated lint "
    "and 512-test results were supplied as evidence; I could not rerun them because this "
    "workspace has no local checkout.\n"
)


def test_1338_verdict_clear_reproducer_refused_with_actionable_code(repo: Path) -> None:
    commit(repo, "app.py")
    head = git(repo, "rev-parse", "HEAD")
    report = repo.parent / "report"
    report.write_text(_PENGUIN_383_VERDICT_CLEAR)
    ledger = repo.parent / "ledger"
    row = bounded.loads(ledger.read_bytes())
    row["reviewed_commit"] = head
    ledger.write_text(json.dumps(row))

    with pytest.raises(gate.Refusal) as exc_info:
        gate.parse_daybreak_report(_PENGUIN_383_VERDICT_CLEAR, state={"head_sha": head, "tree_hash": "0" * 40})
    assert exc_info.value.reason_code == "unstructured_verdict_clear"
    assert exc_info.value.line == 1

    proc = cli("record", "--worktree", str(repo), "--report", str(report))
    assert proc.returncode == 2
    data = bounded.loads(proc.stdout)
    assert data["cleared"] is False
    assert data["reason_code"] == "unstructured_verdict_clear"
    assert data["line"] == 1
    assert "3642316" not in data["reason"]
    assert "512-test" not in data["reason"]


@pytest.mark.parametrize(
    "report_text,expected_code,expected_line",
    [
        (_PENGUIN_383_VERDICT_CLEAR, "unstructured_verdict_clear", 1),
        ("Reviewed-Commit: " + "a" * 40 + "\nVerdict: CLEAR\n", "unstructured_verdict_clear", 2),
        ("```text\n" + CLEAN + "```\n", "fenced_report", 1),
        ("~~~\n" + CLEAN + "~~~\n", "fenced_report", 1),
        ("Pre-table prose intro.\n" + CLEAN, "prose_outside_table", 1),
        (TABLE + "\nStray commentary.\n" + END, "prose_outside_table", 4),
        (CLEAN + "\nTrailing prose.\n", "prose_outside_table", 8),
        (END, "missing_findings_table", 1),
        ("Reviewed-Commit: " + "a" * 40 + "\nFRAMEWORKS_COVERED: CIA\n", "missing_findings_table", None),
        ("Reviewed-Commit: " + "a" * 40 + "\n" + TABLE + END, "empty_findings_table", None),
        (CLEAN, "missing_reviewed_commit", None),
        ("Reviewed-Commit: " + "a" * 39 + "\n" + CLEAN, "malformed_binding", 1),
        ("Reviewed-Commit: " + "a" * 40 + "\nReviewed-Commit: " + "a" * 40 + "\n" + CLEAN, "repeated_binding", 2),
        ("Reviewed-Commit: " + "b" * 40 + "\n" + CLEAN, "binding_mismatch", 1),
        ("  FRAMEWORKS_COVERED: CIA\n" + CLEAN, "malformed_frameworks_line", 1),
        ("**FRAMEWORKS_COVERED:** CIA\n" + CLEAN, "malformed_frameworks_line", 1),
        (
            "Reviewed-Commit: " + "a" * 40 + "\n" + TABLE + "None\nCOVERED: F1\nNOT COVERED: none\nStop rule: S1\n",
            "missing_class_coverage",
            5,
        ),
        (
            "Reviewed-Commit: "
            + "a" * 40
            + "\n"
            + TABLE
            + "None\nCOVERED: F1 S1 O1 L1 P1 B1 E1 K1 T1 D1 G1 X1 (X1 not assessed)\n"
            + "NOT COVERED: none\nStop rule: S1\n",
            "incomplete_class_coverage",
            5,
        ),
        (
            "Reviewed-Commit: "
            + "a" * 40
            + "\n"
            + TABLE
            + "None\nCOVERED: F1 F1 S1 O1 L1 P1 B1 E1 K1 T1 D1 G1 X1\n"
            + "NOT COVERED: none\nStop rule: S1\n",
            "duplicate_class_coverage",
            5,
        ),
        (
            "Reviewed-Commit: "
            + "a" * 40
            + "\n"
            + TABLE
            + "None\nCOVERED: F1 S1 O1 L1 P1 B1 E1 K1 T1 D1 G1 X1\nStop rule: S1\n",
            "missing_not_covered",
            None,
        ),
        (
            "Reviewed-Commit: "
            + "a" * 40
            + "\n"
            + TABLE
            + "None\nCOVERED: F1 S1 O1 L1 P1 B1 E1 K1 T1 D1 G1 X1\nNOT COVERED: none\n",
            "missing_stop_rule",
            None,
        ),
        (
            "Reviewed-Commit: " + "a" * 40 + "\n" + CLEAN.replace("Stop rule: S1", "Stop rule: S3"),
            "ineligible_stop_rule",
            None,
        ),
        (
            "Reviewed-Commit: " + "a" * 40 + "\n" + CLEAN.replace("NOT COVERED: none", "NOT COVERED: auth.py"),
            "uncovered_scope",
            None,
        ),
        (
            "Reviewed-Commit: " + "a" * 40 + "\n" + TABLE + "| f1 | High | FIX |\n" + END,
            "open_blocking_findings",
            None,
        ),
        ("Reviewed-Commit: " + "a" * 40 + "\n| id | note |\n| --- | --- |\n" + END, "invalid_findings_header", 2),
        (
            "Reviewed-Commit: " + "a" * 40 + "\n| id | severity | disposition |\n| f1 | Low | open |\n" + END,
            "missing_table_separator",
            3,
        ),
        (
            "Reviewed-Commit: " + "a" * 40 + "\n" + TABLE + "| f1 | Low |\n" + END,
            "malformed_findings_row",
            4,
        ),
        (
            "Reviewed-Commit: " + "a" * 40 + "\n" + TABLE + "| f1 | Bogus | FIX |\n" + END,
            "unknown_severity",
            4,
        ),
        (
            "Reviewed-Commit: " + "a" * 40 + "\n" + CLEAN + "Stop rule: S1\n",
            "repeated_report_field",
            8,
        ),
        (
            "Reviewed-Commit: " + "a" * 40 + "\n" + CLEAN + "| f1 | Low | open |\n",
            "unexpected_table_after_coverage",
            8,
        ),
    ],
)
def test_1338_diagnostic_reason_codes_and_lines(
    report_text: str, expected_code: str, expected_line: int | None
) -> None:
    state = {"head_sha": "a" * 40, "tree_hash": "c" * 40}
    with pytest.raises(gate.Refusal) as exc_info:
        gate.parse_daybreak_report(report_text, state=state)
    assert exc_info.value.reason_code == expected_code
    assert exc_info.value.line == expected_line


def test_1338_diagnostic_never_echoes_secret_or_raw_report_text(repo: Path) -> None:
    commit(repo, "app.py")
    head = git(repo, "rev-parse", "HEAD")
    sentinel = "CANARY_SECRET_MARKER_987654"
    report = repo.parent / "report"
    report.write_text(f"Reviewed-Commit: {head}\nFRAMEWORKS_COVERED: CIA\n{sentinel}\n" + CLEAN)
    ledger = repo.parent / "ledger"
    row = bounded.loads(ledger.read_bytes())
    row["reviewed_commit"] = head
    ledger.write_text(json.dumps(row))
    proc = cli("record", "--worktree", str(repo), "--report", str(report))
    assert proc.returncode == 2
    data = bounded.loads(proc.stdout)
    assert data["reason_code"] == "prose_outside_table"
    assert data["line"] == 3
    assert sentinel not in proc.stdout
    assert sentinel not in proc.stderr


@pytest.mark.parametrize(
    "wrapper",
    [
        "**Reviewed-Commit:** `{head}`\nFRAMEWORKS_COVERED: CIA\n\n## Findings\n"
        + TABLE
        + "| No findings. | - | - |\n\n---\n## Coverage\n"
        + END,
        "**Reviewed-Commit**: {head}\nFRAMEWORKS_COVERED: CIA\n### Review Results\n" + TABLE + "None.\n" + END,
        "Reviewed-Commit: `{head}`\nFRAMEWORKS_COVERED: CIA\n## Security Review\n---\n"
        + TABLE
        + "| None | - | - |\n### Review Coverage\n"
        + "COVERED: F1 (CLEAR), S1: CLEAR, O1, L1, P1 (FOUND), B1, E1, K1, T1, D1, G1 (N/A), X1: CLEAR\n"
        + "NOT COVERED: none\nStop rule: S1\n",
    ],
)
def test_1338_benign_structural_wrappers_accepted(repo: Path, wrapper: str) -> None:
    commit(repo, "app.py")
    head = git(repo, "rev-parse", "HEAD")
    report = repo.parent / "report"
    report.write_text(wrapper.format(head=head))
    ledger = repo.parent / "ledger"
    row = bounded.loads(ledger.read_bytes())
    row["reviewed_commit"] = head
    ledger.write_text(json.dumps(row))
    receipt = gate.record_receipt(repo, report)
    assert receipt["stop_rule"] == "S1"
    assert sum(receipt["open_findings"].values()) == 0
    assert decision(repo) == "allow"


@pytest.mark.parametrize(
    "hostile",
    [
        "Verdict: CLEAR\n\nNo Critical or High, but command injection remains in app.py:42.\n",
        "Verdict: CLEAR\n\nI could not review 8 files because of a cutoff.\n",
        "Verdict: CLEAR\n\nRefused due to policy filter.\n",
        "Verdict: CLEAR\n\nHigh: authentication bypass.\n",
        "## Findings: 1 High auth bypass\n" + CLEAN,
        "## Coverage (skipped F1)\n" + CLEAN,
        "## Critical issue\n" + CLEAN,
        "| id | severity | disposition |\n---\n| --- | --- | --- |\n" + END,
        TABLE + "---\n| f1 | High | FIX |\n" + END,
        TABLE + "## Coverage\n| f1 | High | FIX |\n" + END,
        CLEAN + "## Coverage\n",
        CLEAN + "---\n",
        "**Reviewed-Commit:** `" + "a" * 40 + "\n" + CLEAN,
        TABLE + END,
        (
            TABLE
            + "None\nCOVERED: F1 S1 O1 L1 P1 B1 E1 K1 T1 D1 G1 X1 (X1 was not reviewed)\n"
            + "NOT COVERED: none\nStop rule: S1\n"
        ),
        (
            TABLE
            + "None\nCOVERED: F1 S1 O1 L1 P1 B1 E1 K1 T1 D1 G1 X1 (X1 not assessed)\n"
            + "NOT COVERED: none\nStop rule: S1\n"
        ),
        (
            TABLE
            + "None\nCOVERED: F1 S1 O1 L1 P1 B1 E1 K1 T1 D1 G1 X1 (X1 excluded)\n"
            + "NOT COVERED: none\nStop rule: S1\n"
        ),
        (
            TABLE
            + "None\nCOVERED: F1 S1 O1 L1 P1 B1 E1 K1 T1 D1 G1 X1 (X1 untouched)\n"
            + "NOT COVERED: none\nStop rule: S1\n"
        ),
        (
            TABLE
            + "None\nCOVERED: F1 S1 O1 L1 P1 B1 E1 K1 T1 D1 G1 X1; free-form prose\n"
            + "NOT COVERED: none\nStop rule: S1\n"
        ),
        TABLE + "None\nCOVERED: F1 S1 O1 L1 P1 B1 E1 K1 T1 D1 G1 X1 (skipped S1)\nNOT COVERED: none\nStop rule: S1\n",
        TABLE
        + "None\nCOVERED: F1 S1 O1 L1 P1 B1 E1 K1 T1 D1 G1 X1 (partial review)\nNOT COVERED: none\nStop rule: S1\n",
    ],
)
def test_1338_adversarial_wrapper_and_verdict_bypasses_refused(hostile: str) -> None:
    with pytest.raises(gate.Refusal):
        gate.parse_daybreak_report(hostile)


def test_1338_framework_prompt_and_codexrun_contract(repo: Path) -> None:
    from safo import codexrun

    commit(repo, "app.py")
    head = git(repo, "rev-parse", "HEAD")
    prompt_data = gate.framework_prompt(repo)
    assert f"Reviewed-Commit: {head}" in prompt_data["prompt"]
    assert "SAFO REVIEW GATE OUTPUT CONTRACT" in prompt_data["prompt"]
    assert "Verdict: CLEAR" in prompt_data["prompt"]
    assert "COVERED: F1 S1 O1 L1 P1 B1 E1 K1 T1 D1 G1 X1" in prompt_data["prompt"]

    raw = (
        b"issue: ChiefGyk3D/scrum-around-and-find-out#1338\n"
        b"local-llm: n/a - code\n"
        b"Review diff mentioning SAFO REVIEW GATE OUTPUT CONTRACT.\n"
    )
    original = codexrun.Prompt(raw, "0" * 64)
    framed = codexrun.append_review_gate_contract(original, head)
    assert framed.data.startswith(raw)
    assert f"\nReviewed-Commit: {head}\n".encode() in framed.data
    assert b"\nFRAMEWORKS_COVERED: " in framed.data
    assert b"Line 1: Reviewed-Commit:" not in framed.data
    assert b"Line 2 " not in framed.data
    assert b"Verdict: CLEAR" in framed.data
    assert framed.sha256 != original.sha256
    assert codexrun.append_review_gate_contract(framed, head) == framed
    with pytest.raises(codexrun.CodexRunError, match="40 lowercase"):
        codexrun.append_review_gate_contract(original, "ABCD")
    oversized = codexrun.Prompt(b"x" * codexrun.MAX_PROMPT_BYTES, "0" * 64)
    with pytest.raises(codexrun.CodexRunError, match="exceeds"):
        codexrun.append_review_gate_contract(oversized, head)


# -- SAFO #1339 Batch A: review_gate.py RG-01..RG-03 ----------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        # RG-01: read-only gh api query-string GETs
        "gh api repos/owner/repo/releases?per_page=5 --jq='.[0].tag_name'",
        "gh api repos/owner/repo/releases?per_page=5 --paginate --jq '.[].tag_name'",
        "gh api --jq '.[0].tag_name' repos/owner/repo/releases?per_page=5",
        "gh api -H 'Accept: application/vnd.github+json' repos/owner/repo/releases?per_page=5",
        "gh api repos/owner/repo/pulls?state=open --jq '.[].number'",
        "gh api repos/o/r/pulls?per_page=5",
        "gh api users/octocat/repos?per_page=5",
        "gh api -X GET repos/o/r/commits?per_page=5",
        "gh api --method=GET repos/o/r/commits?per_page=5",
        "gh api repos/o/r/commits?per_page=5 -X GET",
        "timeout 10 gh api repos/owner/repo/pulls?state=open --jq='.[].number'",
        # RG-02: read-only GraphQL queries and non-creating /pulls/<N> endpoints
        'gh api graphql -f query=\'query { repository(owner:"o", name:"r") { pullRequest(number:1) { state } } }\'',
        (
            "gh api graphql -F owner=o -F name=r "
            "-f query='query($owner: String!, $name: String!) { repository(owner: $owner, name: $name) { name } }'"
        ),
        "gh api graphql -f query='{ viewer { login } }'",
        "gh api graphql -f 'query=# read-only\nquery { viewer { login } }'",
        "gh api graphql --paginate -f query='query($endCursor: String) { viewer { login } }'",
        "gh api repos/owner/repo/pulls/123/comments -f body='Fixed in commit abc'",
        "gh api repos/owner/repo/pulls/123/comments/456/replies -f body='Fixed'",
        "gh api repos/owner/repo/pulls/123/reviews -f event=COMMENT -f body='LGTM'",
        "gh api repos/owner/repo/pulls/123/requested_reviewers -f 'reviewers[]=alice'",
        "gh api -X PATCH repos/owner/repo/pulls/123 -f state=closed",
        "gh api --method=PATCH repos/owner/repo/pulls/123 -f title='Updated'",
        "gh api -X GET repos/owner/repo/pulls -f state=open",
        "bash -c \"gh api graphql -f query='query { viewer { login } }'\"",
        "timeout 10 gh api repos/owner/repo/pulls/123/comments -f body='Fixed'",
    ],
)
def test_1339_rg01_rg02_readonly_and_noncreating_api_allowed(command: str) -> None:
    assert gate.evaluate_hook_event(event(Path("/missing"), command)) is None


@pytest.mark.parametrize(
    "command",
    [
        # RG-02 hostile GraphQL and REST bypasses
        "gh api graphql -f query='mutation { createPullRequest(input: {}) { pullRequest { url } } }'",
        (
            "gh api graphql -f "
            "query='query { viewer { login } } mutation { createPullRequest(input: {}) { clientMutationId } }'"
        ),
        "gh api graphql -f query='query { viewer { login } }' -f query='mutation { x }'",
        "gh api graphql -f query='subscription { x }'",
        "gh api graphql -f query='query { viewer { login } }' -F vars=@file.json",
        "gh api graphql -F query=@-",
        'gh api graphql -f query="$Q"',
        "gh api graphql -f query='query { viewer { login } }' --input body.json",
        "gh api graphql -f query='query { viewer { login } }' -X DELETE",
        "bash -c \"gh api graphql -f query='mutation { createPullRequest(input: {}) { clientMutationId } }'\"",
        "bash -c 'gh api -X POST repos/owner/repo/pulls'",
        "gh api repos/owner/repo/pulls/123/../../pulls -f title=hi",
        "gh api repos/owner/repo/pulls/123/%2e%2e/pulls -f title=hi",
        "gh api repos/owner/repo/pulls/123 -X POST",
        "gh api repos/owner/repo/pulls/123 -f state=closed",
        "gh api repos/owner/repo/pulls/ -X POST",
        "gh api repos/owner/repo/pulls/123/comments --input payload.json",
        "gh api repos/owner/repo/pulls/$NUM/comments -f body=hi",
        "gh api -iXPOST repos/owner/repo/pulls",
        # Round 1 Daybreak RG-01 + IND-01 + IND-02 regressions
        "gh api repos/o/r/%70ulls -f title=hi -f head=h -f base=main",
        "gh api repos/o/r/%2570ulls -f title=hi -f head=h -f base=main",
        "gh api %67raphql -f query='mutation { createPullRequest(input: {}) { clientMutationId } }'",
        "gh api repos/o/r/issues/..%2fpulls -f title=hi",
        'ruby -e \'exec "gh", "api", "repos/o/r/%70ulls", "-f", "title=hi"\'',
        "BASH_ENV=/tmp/p.sh bash -c 'gh api graphql -f query=\"query { viewer { login } }\"'",
        "ENV=/tmp/p.sh sh -c 'gh api graphql -f query=\"query { viewer { login } }\"'",
        "PATH=/tmp/evil bash -c 'gh api graphql -f query=\"query { viewer { login } }\"'",
        "bash --rcfile /tmp/p.sh -i -c 'gh api graphql -f query=\"query { viewer { login } }\"'",
        "bash -c 'gh api graphql -f query=\"query { viewer { login } }\"' _ extra_arg",
        "gh api 'graphql?query=mutation{mergePullRequest(input:{}){clientMutationId}}'",
        "gh api 'graphql?query=query{viewer{login}}'",
        "gh api %67raphql",
        "gh api repos/o/r/../graphql",
    ],
)
def test_1339_rg02_hostile_api_bypasses_denied(command: str) -> None:
    assert decision(Path("/missing"), command) == "deny"


@pytest.mark.parametrize(
    "command_template",
    [
        "gh pr create --title 'Fix bug' --body 'Fixes #123' 2>&1",
        "gh pr create --title 'Fix bug' --body-file - <<'EOF'\nFixes #123\nEOF",
        "gh pr create --title 'Fix bug' -F - <<'EOF'\nFixes #123\nEOF",
        "gh pr create --title 'Fix bug' --body-file=- <<'EOF'\nFixes #123\nEOF",
        "gh pr create --title 'Fix bug' --body-file - <<-'EOF'\n\tFixes #123\n\tEOF",
        "gh pr create --title 'Fix bug' --body-file - <<'EOF' 2>&1\nFixes #123\nEOF",
        "gh pr create --title 'Fix bug' --body-file - 2>&1 <<'EOF'\nFixes #123\nEOF",
        "cd '{repo}' && gh pr create --title 'Fix bug' --body-file - <<'EOF'\nFixes #123\nEOF",
        "gh pr create --title 'Fix bug' --body-file - <<'EOF'\nMentions GH_REPO=foo safely\nEOF\n",
    ],
)
def test_1339_rg03_pr_create_heredoc_and_stderr_merge_gated_then_allowed(repo: Path, command_template: str) -> None:
    commit(repo, "app.py")
    bind_report(repo)
    command = command_template.format(repo=repo)
    cwd = repo.parent if command.startswith("cd ") else repo
    assert decision(cwd, command) == "deny"
    gate.record_receipt(repo, repo.parent / "report")
    assert decision(cwd, command) == "allow"


@pytest.mark.parametrize(
    "command_template",
    [
        "gh pr create --title 'Fix' --body-file - <<EOF\n$(id)\nEOF",
        "gh pr create --title 'Fix' --body-file - <<EOF\nFixes #123\nEOF",
        "gh pr create --title 'Fix' --body-file - <<'EOF'\nFixes #123\nEOF\necho pwned",
        "gh pr create --title 'Fix' --body-file - <<'EOF' && true\nFixes #123\nEOF",
        "gh pr create --title 'Fix' --body-file - <<'EOF' | cat\nFixes #123\nEOF",
        "gh pr create --title 'Fix' --body 'hi' > /tmp/out",
        "gh pr create --title 'Fix' --body 'hi' 2>/dev/null",
        "gh pr create --title 'Fix' --body 'hi' <<'EOF'\nFixes #123\nEOF",
        "gh pr create --title -F --body - <<'EOF'\nFixes #123\nEOF",
        "gh pr create --title 'Fix' --body-file - <<'A' <<'B'\nx\nA\ny\nB",
        "cd '{repo}' <<'EOF'\nx\nEOF\ngh pr create",
        "gh pr create --title 'Fix' --body-file - <<'EOF'\nFixes #123\nEOF ",
    ],
)
def test_1339_rg03_hostile_heredoc_and_redirect_bypasses_denied(repo: Path, command_template: str) -> None:
    recorded(repo)
    command = command_template.format(repo=repo)
    cwd = repo.parent if command.startswith("cd ") else repo
    assert decision(cwd, command) == "deny"
