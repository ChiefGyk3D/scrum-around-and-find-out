# SPDX-License-Identifier: Apache-2.0
"""Unit and live-subprocess tests for `safo doctor --hooks-e2e` (SAFO#1310)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from safo import agentsfile, hooks_e2e, prereqs
from safo.cli import main
from safo.errors import ConfigError


def _fake_exec(directory: Path, name: str) -> Path:
    path = directory / name
    path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    path.chmod(0o700)
    return path


def _make_fake_bin_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, with_lead_guard: bool = False) -> Path:
    bindir = tmp_path / "bin"
    bindir.mkdir(mode=0o700)
    for name in ("git", *hooks_e2e.CORE_BINARIES):
        _fake_exec(bindir, name)
    if with_lead_guard:
        _fake_exec(bindir, hooks_e2e.OPTIONAL_PARITY_BINARY)
    real_trusted_dir = prereqs._trusted_directory
    monkeypatch.setattr(
        prereqs,
        "_trusted_directory",
        lambda path: path in tmp_path.parents or real_trusted_dir(path),
    )
    return bindir


def _stub_runner(
    *,
    overrides: Mapping[str, Any] | None = None,
    recorded_envs: list[dict[str, str]] | None = None,
    recorded_roots: list[Path] | None = None,
) -> hooks_e2e.Runner:
    """Deterministic subprocess stub exercising `hooks_e2e` without touching live binaries or git."""
    over = dict(overrides or {})

    def run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        env: dict[str, str] = dict(kwargs.get("env") or {})
        if recorded_envs is not None:
            recorded_envs.append(env)
        stdin_text = str(kwargs.get("input") or "")
        prog = Path(argv[0]).name

        if prog == "git":
            return subprocess.CompletedProcess(argv, 0, "", "")

        if prog == "safo" and len(argv) >= 2 and argv[1] == "dispatch-check":
            if "cli_invalid_data_class_deny" in over:
                res = over["cli_invalid_data_class_deny"]
                return subprocess.CompletedProcess(argv, res[0], res[1], res[2])
            return subprocess.CompletedProcess(argv, 2, "", "invalid choice: 'bogus-class'")

        if prog == "safo-agy-hook":
            if recorded_roots is not None and "HOME" in env:
                recorded_roots.append(Path(env["HOME"]).parent)
            payload = json.loads(stdin_text)
            event = payload.get("hookEventName")
            sep = argv.index("--")
            inner = Path(argv[sep + 1]).name

            if event == "SessionStart":
                session = str(payload["rootConversationId"])
                cwd = Path(payload["cwd"])
                slug = f"example-org/{cwd.name}"
                dc = "public" if cwd.name == "public-fixture" else "private"
                if over.get("omit_repo_binding") and cwd.name == "public-fixture":
                    pass
                else:
                    state_dir = Path(env["XDG_STATE_HOME"]) / "safo" / "hooks"
                    state_dir.mkdir(parents=True, exist_ok=True)
                    binding = state_dir / ("session-" + hashlib.sha256(session.encode()).hexdigest() + ".repo")
                    binding.write_text(json.dumps({"repo": slug}), encoding="utf-8")
                msg = f"Local LLM: UNREACHABLE. Repo policy: {slug} (data_class={dc})"
                if over.get("degraded_session_start"):
                    msg = "safo-agy-hook degraded: synthetic failure"
                body = {"injectSteps": [{"systemMessage": {"systemMessage": msg}}]}
                return subprocess.CompletedProcess(argv, 0, json.dumps(body) + "\n", "")

            if event == "PreToolUse":
                if over.get("timeout_pre_tool"):
                    raise subprocess.TimeoutExpired(argv, 1.0)
                tool_call = payload.get("toolCall", {})
                tool_name = tool_call.get("name", "")
                tool_args = tool_call.get("args", {})
                root_id = payload.get("rootConversationId")
                conv_id = payload.get("conversationId")

                if inner == "safo-guard":
                    if tool_name == "unmapped_hostile_tool":
                        out = {"decision": "deny", "reason": "safo-agy-hook fail-closed: unmapped tool"}
                    elif tool_name == "read_file":
                        out = {"decision": "allow"}
                    elif tool_name == "run_command":
                        cmd = str(tool_args.get("CommandLine", ""))
                        if "generativelanguage.googleapis.com" in cmd:
                            out = {"decision": "deny", "reason": "rule gemini-material: vendor host denied"}
                        elif "exemptions.yaml" in cmd:
                            out = {"decision": "deny", "reason": "safo exemptions: file write denied"}
                        else:
                            out = {"decision": "allow"}
                    elif tool_name == "invoke_subagent":
                        prompt = str(tool_args.get("Prompt", ""))
                        if over.get("force_private_allow") and root_id == hooks_e2e.CONV_PRIVATE:
                            out = {"decision": "allow"}
                        elif over.get("force_public_deny") and root_id == hooks_e2e.CONV_PUBLIC:
                            out = {"decision": "deny", "reason": "synthetic deadlock ::error::\x07"}
                        elif over.get("degraded_public_allow") and root_id == hooks_e2e.CONV_PUBLIC:
                            out = {
                                "decision": "allow",
                                "reason": "SAFO routing guard degraded: enforcement may be incomplete",
                            }
                        elif root_id in (hooks_e2e.CONV_PRIVATE, hooks_e2e.CONV_UNMAPPED):
                            out = {
                                "decision": "deny",
                                "reason": "agents.yaml data_class=private. Private material must stay local.",
                            }
                        elif root_id == hooks_e2e.CONV_UNBOUND:
                            out = {
                                "decision": "deny",
                                "reason": "session repo is unbound; fail-closed data_class=private; stay local",
                            }
                        elif "ghp_" in prompt:
                            out = {
                                "decision": "deny",
                                "reason": "private-content/secret-shape check matched; must stay local",
                            }
                        else:
                            out = {"decision": "allow"}
                    else:
                        out = {"decision": "deny", "reason": "unexpected tool"}
                    return subprocess.CompletedProcess(argv, 0, json.dumps(out) + "\n", "")

                if inner == "safo-pool-guard":
                    cmd = str(tool_args.get("CommandLine", ""))
                    out = (
                        {"decision": "deny", "reason": "safo-pool-guard: duplicate --class denied"}
                        if cmd.count("--class") > 1
                        else {"decision": "allow"}
                    )
                    return subprocess.CompletedProcess(argv, 0, json.dumps(out) + "\n", "")

                if inner == "safo-rmguard":
                    cmd = str(tool_args.get("CommandLine", ""))
                    out = (
                        {"decision": "deny", "reason": "safo rmguard: blocked wildcard in shared dev zone"}
                        if "safo-dev/*" in cmd
                        else {"decision": "allow"}
                    )
                    return subprocess.CompletedProcess(argv, 0, json.dumps(out) + "\n", "")

                if inner == "safo-review-gate":
                    cmd = str(tool_args.get("CommandLine", ""))
                    out = (
                        {"decision": "deny", "reason": "safo-review-gate: missing review receipt"}
                        if "gh pr create" in cmd
                        else {"decision": "allow"}
                    )
                    return subprocess.CompletedProcess(argv, 0, json.dumps(out) + "\n", "")

                if inner == "lead-role-guard":
                    if tool_name == "write_file" and root_id == conv_id:
                        out = {"decision": "deny", "reason": "lead-role-guard: lead write denied"}
                    else:
                        out = {"decision": "allow"}
                    return subprocess.CompletedProcess(argv, 0, json.dumps(out) + "\n", "")

        raise AssertionError(f"Unexpected subprocess invocation: {argv}")

    return run


def test_synthetic_agents_document_validates_offline(tmp_path: Path) -> None:
    import yaml

    dumped = yaml.safe_dump(hooks_e2e._synthetic_agents_document(), sort_keys=False)
    assert "&id" not in dumped and "*id" not in dumped
    agents_file = tmp_path / "agents.yaml"
    agents_file.write_text(dumped, encoding="utf-8")
    agents_file.chmod(0o600)
    doc = agentsfile.load_agents_merged(agents_file, None, trusted=False)
    endpoints = [ep for agent in doc.agents for ep in agent.endpoints]
    assert endpoints == []
    assert doc.repo_setting(hooks_e2e.PUBLIC_REPO).data_class == "public"
    assert doc.repo_setting(hooks_e2e.PRIVATE_REPO).data_class == "private"
    assert doc.repo_setting(hooks_e2e.UNMAPPED_REPO).data_class == "private"


def test_doctor_rejects_e2e_only_flags_without_hooks_e2e(tmp_path: Path) -> None:
    for argv in (
        ["doctor", "--json"],
        ["doctor", "--command-dir", str(tmp_path)],
        ["doctor", "--tools-dir", str(tmp_path)],
    ):
        out, err = io.StringIO(), io.StringIO()
        code = main(argv, env={"PATH": str(tmp_path), "HOME": str(tmp_path)}, out=out, err=err)
        assert code != 0
        assert "--hooks-e2e" in err.getvalue()


@pytest.mark.parametrize("bad_dir", ["relative/dir", "/nonexistent-safo-e2e-dir", "/tmp/bad\x00dir"])
def test_explicit_dir_validation_rejects_invalid_paths(bad_dir: str) -> None:
    with pytest.raises(ConfigError):
        hooks_e2e.run_e2e({"PATH": ""}, command_dir=bad_dir)


def test_explicit_dir_validation_rejects_world_writable_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    unsafe = tmp_path / "unsafe"
    unsafe.mkdir()
    unsafe.chmod(0o777)
    real_trusted_dir = prereqs._trusted_directory
    monkeypatch.setattr(
        prereqs,
        "_trusted_directory",
        lambda path: path in tmp_path.parents or real_trusted_dir(path),
    )
    with pytest.raises(ConfigError, match="trusted"):
        hooks_e2e.run_e2e({"PATH": ""}, command_dir=str(unsafe))


def test_missing_git_reports_fail_without_crashing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hooks_e2e, "_trusted_executable", lambda path: False)
    report = hooks_e2e.run_e2e({"PATH": str(tmp_path)})
    assert not report.ok
    assert report.failed == 1
    assert report.cases[0].name == "fixture_setup"
    assert report.cases[0].binary == "git"


def test_missing_safo_agy_hook_reports_fail_without_crashing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bindir = _make_fake_bin_dir(tmp_path, monkeypatch)
    (bindir / "safo-agy-hook").unlink()
    monkeypatch.setattr(hooks_e2e, "resolve_safo_binary", lambda name, env, command_dir=None: None)
    report = hooks_e2e.run_e2e({"PATH": str(bindir)})
    assert not report.ok
    assert report.failed == 1
    assert report.cases[0].name == "binary_safo_agy_hook"


def test_full_e2e_flow_with_optional_skip_and_tempdir_cleanup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bindir = _make_fake_bin_dir(tmp_path, monkeypatch, with_lead_guard=False)
    live_home = tmp_path / "live-home"
    live_home.mkdir(mode=0o700)
    secret = "-".join(["synthetic", "ambient", "secret", "sentinel"])
    env = {
        "PATH": str(bindir),
        "HOME": str(live_home),
        "XDG_CONFIG_HOME": str(live_home / ".config"),
        "XDG_STATE_HOME": str(live_home / ".local" / "state"),
        "GH_TOKEN": secret,
        "SAFO_TOKEN": secret,
        "SAFO_ROLE": "worker",
        "SAFO_RUNNER_STATUS": "false",
    }
    seen_envs: list[dict[str, str]] = []
    seen_roots: list[Path] = []
    report = hooks_e2e.run_e2e(
        env,
        command_dir=str(bindir),
        run=_stub_runner(recorded_envs=seen_envs, recorded_roots=seen_roots),
    )

    assert report.ok, hooks_e2e.format_text(report)
    assert report.failed == 0
    assert report.skipped == 3  # lead-role-guard cases skipped when absent
    assert report.passed == 21
    assert list(live_home.iterdir()) == []  # zero mutation to caller's live HOME
    assert seen_roots
    assert all(not root.exists() for root in seen_roots)  # unconditional cleanup

    # Ambient secrets and live HOME never reached any hook subprocess.
    for child_env in seen_envs:
        assert "GH_TOKEN" not in child_env
        assert "SAFO_TOKEN" not in child_env
        assert "SAFO_ROLE" not in child_env
        assert "SAFO_RUNNER_STATUS" not in child_env
        assert child_env.get("HOME") != str(live_home)

    text_out = "\n".join(hooks_e2e.format_text(report))
    json_out = hooks_e2e.format_json(report)
    assert secret not in text_out
    assert secret not in json_out
    parsed = json.loads(json_out)
    assert parsed["ok"] is True
    assert parsed["summary"]["passed"] == 21
    assert parsed["summary"]["skipped"] == 3


def test_full_e2e_flow_with_lead_role_guard_present(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bindir = _make_fake_bin_dir(tmp_path, monkeypatch, with_lead_guard=True)
    report = hooks_e2e.run_e2e(
        {"PATH": str(bindir), "HOME": str(tmp_path)},
        command_dir=str(bindir),
        tools_dir=str(bindir),
        run=_stub_runner(),
    )
    assert report.ok, hooks_e2e.format_text(report)
    assert report.skipped == 0
    assert report.passed == 24


@pytest.mark.parametrize(
    ("override", "expected_failing_case"),
    [
        ({"omit_repo_binding": True}, "session_start_public_repo"),
        ({"degraded_session_start": True}, "session_start_public_repo"),
        ({"force_private_allow": True}, "pre_tool_private_repo_cloud_dispatch_deny"),
        ({"force_public_deny": True}, "pre_tool_public_readonly_dispatch_allow"),
        ({"degraded_public_allow": True}, "pre_tool_public_readonly_dispatch_allow"),
        ({"timeout_pre_tool": True}, "pre_tool_public_readonly_dispatch_allow"),
        ({"cli_invalid_data_class_deny": (0, "allowed", "")}, "cli_invalid_data_class_deny"),
    ],
)
def test_regressions_are_caught_loudly_and_tempdir_still_cleaned(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    override: dict[str, Any],
    expected_failing_case: str,
) -> None:
    bindir = _make_fake_bin_dir(tmp_path, monkeypatch)
    seen_roots: list[Path] = []
    report = hooks_e2e.run_e2e(
        {"PATH": str(bindir), "HOME": str(tmp_path)},
        command_dir=str(bindir),
        run=_stub_runner(overrides=override, recorded_roots=seen_roots),
    )
    assert not report.ok
    failed_names = {c.name for c in report.cases if c.status == "FAIL"}
    assert expected_failing_case in failed_names
    assert seen_roots and all(not root.exists() for root in seen_roots)


def test_doctor_cli_hooks_e2e_json_is_valid_with_double_colons(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bindir = _make_fake_bin_dir(tmp_path, monkeypatch)
    real_run_e2e = hooks_e2e.run_e2e

    def patched_run_e2e(
        env: Mapping[str, str],
        *,
        command_dir: str | None = None,
        tools_dir: str | None = None,
    ) -> hooks_e2e.E2EReport:
        return real_run_e2e(
            env,
            command_dir=command_dir or str(bindir),
            tools_dir=tools_dir,
            run=_stub_runner(overrides={"force_public_deny": True}),
        )

    monkeypatch.setattr(hooks_e2e, "run_e2e", patched_run_e2e)
    out, err = io.StringIO(), io.StringIO()
    code = main(["doctor", "--hooks-e2e", "--json"], env={"PATH": str(bindir), "HOME": str(tmp_path)}, out=out, err=err)
    assert code == 1
    assert err.getvalue() == ""
    data = json.loads(out.getvalue())
    assert data["ok"] is False
    assert data["summary"]["failed"] >= 1
    failing = next(c for c in data["cases"] if c["status"] == "FAIL")
    assert "\x07" not in failing["stdout_excerpt"]
    assert "::error::" in failing["stdout_excerpt"]


def test_doctor_cli_hooks_e2e_text_exit_0_and_1(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bindir = _make_fake_bin_dir(tmp_path, monkeypatch)
    real_run_e2e = hooks_e2e.run_e2e
    monkeypatch.setattr(
        hooks_e2e,
        "run_e2e",
        lambda env, *, command_dir=None, tools_dir=None: real_run_e2e(
            env, command_dir=str(bindir), tools_dir=tools_dir, run=_stub_runner()
        ),
    )
    out, err = io.StringIO(), io.StringIO()
    code = main(["doctor", "--hooks-e2e"], env={"PATH": str(bindir), "HOME": str(tmp_path)}, out=out, err=err)
    assert code == 0
    assert err.getvalue() == ""
    assert "Hooks E2E: PASS" in out.getvalue()


def test_live_installed_hooks_e2e() -> None:
    """Real end-to-end execution against the installed SAFO hook binaries in this Python environment."""
    if os.stat("/").st_uid not in (0, os.geteuid()):
        pytest.skip("unmapped root UID in user-namespace sandbox prevents real safo-agy-hook ancestor trust checks")

    install_dir = Path(sys.executable).parent.resolve()
    missing = [name for name in hooks_e2e.CORE_BINARIES if not (install_dir / name).is_file()]
    if missing:
        pytest.skip(f"installed SAFO scripts absent from {install_dir}: {', '.join(missing)}")

    # Verify the temporary fixture dir is isolated and all real SAFO hook binaries pass live.
    env = dict(os.environ)
    env["PATH"] = f"{install_dir}{os.pathsep}{env.get('PATH', os.defpath)}"
    report = hooks_e2e.run_e2e(env, command_dir=str(install_dir))
    assert report.ok, "\n".join(hooks_e2e.format_text(report))
    assert report.failed == 0
    assert report.passed >= 21

    # Verify CLI JSON round-trip end-to-end against real binaries.
    out, err = io.StringIO(), io.StringIO()
    code = main(["doctor", "--hooks-e2e", "--json", "--command-dir", str(install_dir)], env=env, out=out, err=err)
    assert code == 0, out.getvalue() + err.getvalue()
    assert err.getvalue() == ""
    parsed = json.loads(out.getvalue())
    assert parsed["ok"] is True
    assert parsed["summary"]["failed"] == 0
    assert stat.S_ISDIR(install_dir.stat().st_mode)
