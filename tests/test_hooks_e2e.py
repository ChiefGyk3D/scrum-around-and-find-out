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


def _fake_bin(directory: Path, name: str) -> Path:
    path = directory / name
    path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    path.chmod(0o700)
    return path


def _make_fake_world(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, with_lead_guard: bool = False
) -> tuple[Path, Path]:
    bindir = tmp_path / "bin"
    bindir.mkdir(mode=0o700)
    tmpdir = tmp_path / "safe-tmp"
    tmpdir.mkdir(mode=0o700)
    for name in ("git", *hooks_e2e.CORE_BINARIES):
        _fake_bin(bindir, name)
    if with_lead_guard:
        _fake_bin(bindir, hooks_e2e.OPTIONAL_PARITY_BINARY)
    real_trusted_dir = prereqs._trusted_directory
    monkeypatch.setattr(
        prereqs,
        "_trusted_directory",
        lambda path: path in tmp_path.parents or real_trusted_dir(path),
    )
    real_safe_stat = hooks_e2e._is_safe_temp_dir_stat

    def patched_safe_stat(info: os.stat_result) -> bool:
        # Allow ancestor dirs above tmp_path in user-namespace sandboxes while checking tmp_path and below strictly.
        if info.st_ino in {p.stat().st_ino for p in tmp_path.parents}:
            return True
        return real_safe_stat(info)

    monkeypatch.setattr(hooks_e2e, "_is_safe_temp_dir_stat", patched_safe_stat)
    return bindir, tmpdir


def _stub_runner(
    *,
    overrides: Mapping[str, Any] | None = None,
    recorded_envs: list[dict[str, str]] | None = None,
    recorded_roots: list[Path] | None = None,
) -> hooks_e2e.Runner:
    """Deterministic subprocess stub exercising `hooks_e2e` without touching live binaries or git."""
    over = dict(overrides or {})

    def _cp(argv: list[str], rc: int, out: str | bytes, err: str | bytes = b"") -> subprocess.CompletedProcess[bytes]:
        out_b = out.encode("utf-8") if isinstance(out, str) else out
        err_b = err.encode("utf-8") if isinstance(err, str) else err
        return subprocess.CompletedProcess(argv, rc, out_b, err_b)

    def run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        env: dict[str, str] = dict(kwargs.get("env") or {})
        if recorded_envs is not None:
            recorded_envs.append(env)
        raw_input = kwargs.get("input") or b""
        stdin_text = raw_input.decode("utf-8", errors="replace") if isinstance(raw_input, bytes) else str(raw_input)
        prog = Path(argv[0]).name

        if prog == "git":
            return _cp(argv, 0, b"", b"")

        if prog == "safo" and len(argv) >= 2 and argv[1] == "dispatch-check":
            if "cli_invalid_data_class_deny" in over:
                res = over["cli_invalid_data_class_deny"]
                return _cp(argv, res[0], res[1], res[2])
            return _cp(argv, 2, b"", b"error: argument --data-class: invalid choice: 'bogus-class'")

        if prog == "safo-agy-hook":
            if recorded_roots is not None and "HOME" in env:
                root = Path(env["HOME"]).parent
                recorded_roots.append(root)
                if over.get("plant_readonly_fixture") and not (root / "ro-subdir").exists():
                    ro_dir = root / "ro-subdir"
                    ro_dir.mkdir()
                    ro_file = ro_dir / "locked.txt"
                    ro_file.write_text("locked\n", encoding="utf-8")
                    ro_file.chmod(0o400)
                    ro_dir.chmod(0o500)
            payload = json.loads(stdin_text)
            event = payload.get("hookEventName")
            sep = argv.index("--")
            inner = Path(argv[sep + 1]).name

            if event == "SessionStart":
                session = str(payload["rootConversationId"])
                cwd = Path(payload["cwd"])
                slug = f"example-org/{cwd.name}"
                dc = "public" if cwd.name in ("public-fixture", "docs-only-fixture") else "private"
                if over.get("omit_repo_binding") and cwd.name == "public-fixture":
                    pass
                elif over.get("symlink_repo_binding") and cwd.name == "public-fixture":
                    state_dir = Path(env["XDG_STATE_HOME"]) / "safo" / "hooks"
                    state_dir.mkdir(parents=True, exist_ok=True)
                    target = state_dir / "symlink-target.json"
                    target.write_text(json.dumps({"repo": slug}), encoding="utf-8")
                    binding = state_dir / ("session-" + hashlib.sha256(session.encode()).hexdigest() + ".repo")
                    binding.symlink_to(target)
                else:
                    state_dir = Path(env["XDG_STATE_HOME"]) / "safo" / "hooks"
                    state_dir.mkdir(parents=True, exist_ok=True)
                    binding = state_dir / ("session-" + hashlib.sha256(session.encode()).hexdigest() + ".repo")
                    binding.write_text(json.dumps({"repo": slug}), encoding="utf-8")
                msg = f"Local LLM: UNREACHABLE. Repo policy: {slug} (data_class={dc})"
                if over.get("degraded_session_start"):
                    msg = "safo-agy-hook degraded: synthetic failure"
                body = {"injectSteps": [{"systemMessage": {"systemMessage": msg}}]}
                return _cp(argv, 0, json.dumps(body) + "\n")

            if event == "PreToolUse":
                if over.get("timeout_pre_tool"):
                    raise subprocess.TimeoutExpired(argv, 1.0)
                if over.get("invalid_utf8_on") == inner:
                    return _cp(argv, 0, b"\xff\xfe\x80invalid-json", b"\xff\xfeerr")
                if over.get("duplicate_json_key_on") == inner:
                    return _cp(argv, 0, '{"decision": "allow", "decision": "deny"}\n')
                tool_call = payload.get("toolCall", {})
                tool_name = tool_call.get("name", "")
                tool_args = tool_call.get("args", {})
                root_id = payload.get("rootConversationId")
                conv_id = payload.get("conversationId")
                cwd_name = Path(str(payload.get("cwd", ""))).name

                if over.get("shim_fallback_on") == inner:
                    return _cp(argv, 0, json.dumps({"decision": "deny", "reason": "safo-agy-hook: denied by guard"}))
                if over.get("shim_fail_closed_on") == inner:
                    return _cp(
                        argv,
                        0,
                        json.dumps({"decision": "deny", "reason": "safo-agy-hook fail-closed: guard crashed"}),
                    )

                if inner == "safo-guard":
                    if tool_name == "unmapped_hostile_tool":
                        out = {"decision": "deny", "reason": "safo-agy-hook fail-closed: unmapped tool"}
                    elif tool_name == "read_file":
                        out = {"decision": "allow"}
                    elif tool_name == "run_command":
                        cmd = str(tool_args.get("CommandLine", ""))
                        if "cat <<EOF" in cmd and "/v1beta/models" in cmd:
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
                    return _cp(argv, 0, json.dumps(out) + "\n")

                if inner == "safo-pool-guard":
                    cmd = str(tool_args.get("CommandLine", ""))
                    out = (
                        {"decision": "deny", "reason": "safo-pool-guard: ambiguous repeated --class flag"}
                        if cmd.count("--class") > 1
                        else {"decision": "allow"}
                    )
                    return _cp(argv, 0, json.dumps(out) + "\n")

                if inner == "safo-rmguard":
                    cmd = str(tool_args.get("CommandLine", ""))
                    out = (
                        {"decision": "deny", "reason": "safo rmguard: blocked, a glob inside a shared dev directory"}
                        if "safo-dev/*" in cmd
                        else {"decision": "allow"}
                    )
                    return _cp(argv, 0, json.dumps(out) + "\n")

                if inner == "safo-review-gate":
                    cmd = str(tool_args.get("CommandLine", ""))
                    if "gh pr create" in cmd:
                        if cwd_name == "docs-only-fixture" and not over.get("break_review_gate_docs"):
                            out = {"decision": "allow", "reason": "Docs-only changes do not require a review receipt."}
                        else:
                            out = {
                                "decision": "deny",
                                "reason": "Cannot verify the hook input, Git state or review receipt.",
                            }
                    else:
                        out = {"decision": "allow"}
                    return _cp(argv, 0, json.dumps(out) + "\n")

                if inner == "lead-role-guard":
                    if tool_name == "write_file" and root_id == conv_id:
                        out = {
                            "decision": "deny",
                            "reason": "lead-role-guard: The target is inside a git work tree. Dispatch an agent.",
                        }
                    else:
                        out = {"decision": "allow"}
                    return _cp(argv, 0, json.dumps(out) + "\n")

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
    assert doc.repo_setting(hooks_e2e.DOCS_ONLY_REPO).data_class == "public"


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


@pytest.mark.parametrize("bad_kind", ["relative", "world_writable", "symlink", "live_config", "live_state", "live_xdg"])
def test_unsafe_tmpdir_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_kind: str) -> None:
    bindir, safe_tmp = _make_fake_world(tmp_path, monkeypatch)
    live_home = tmp_path / "live-home"
    (live_home / ".config" / "safo").mkdir(parents=True, mode=0o700)
    (live_home / ".local" / "state" / "safo").mkdir(parents=True, mode=0o700)
    xdg_cfg = tmp_path / "custom-xdg-config"
    xdg_cfg.mkdir(mode=0o700)

    if bad_kind == "relative":
        bad_tmp = "relative/tmp"
    elif bad_kind == "world_writable":
        ww = tmp_path / "ww"
        ww.mkdir()
        ww.chmod(0o777)
        bad_tmp = str(ww)
    elif bad_kind == "symlink":
        link = tmp_path / "link-tmp"
        link.symlink_to(safe_tmp)
        bad_tmp = str(link)
    elif bad_kind == "live_config":
        bad_tmp = str(live_home / ".config" / "safo")
    elif bad_kind == "live_state":
        bad_tmp = str(live_home / ".local" / "state" / "safo")
    else:
        bad_tmp = str(xdg_cfg)

    env = {
        "PATH": str(bindir),
        "HOME": str(live_home),
        "XDG_CONFIG_HOME": str(xdg_cfg),
        "TMPDIR": bad_tmp,
    }
    with pytest.raises(ConfigError):
        hooks_e2e.run_e2e(env, command_dir=str(bindir), run=_stub_runner())


def test_missing_git_reports_fail_without_crashing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _, safe_tmp = _make_fake_world(tmp_path, monkeypatch)
    monkeypatch.setattr(hooks_e2e, "_trusted_executable", lambda path: False)
    report = hooks_e2e.run_e2e({"PATH": str(tmp_path), "TMPDIR": str(safe_tmp)})
    assert not report.ok
    assert report.failed == 1
    assert report.cases[0].name == "fixture_setup"
    assert report.cases[0].binary == "git"


def test_missing_safo_agy_hook_reports_fail_without_crashing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bindir, safe_tmp = _make_fake_world(tmp_path, monkeypatch)
    (bindir / "safo-agy-hook").unlink()
    monkeypatch.setattr(hooks_e2e, "resolve_safo_binary", lambda name, env, command_dir=None: None)
    report = hooks_e2e.run_e2e({"PATH": str(bindir), "TMPDIR": str(safe_tmp)})
    assert not report.ok
    assert report.failed == 1
    assert report.cases[0].name == "binary_safo_agy_hook"


def test_full_e2e_flow_isolation_path_filtering_and_cleanup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bindir, safe_tmp = _make_fake_world(tmp_path, monkeypatch, with_lead_guard=False)
    live_home = tmp_path / "live-home"
    live_home.mkdir(mode=0o700)
    untrusted_bin = tmp_path / "untrusted-bin"
    untrusted_bin.mkdir()
    untrusted_bin.chmod(0o777)
    secret = "-".join(["synthetic", "ambient", "secret", "sentinel"])
    env = {
        "PATH": f".:{untrusted_bin}:{bindir}",
        "TMPDIR": str(safe_tmp),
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
        run=_stub_runner(
            overrides={"plant_readonly_fixture": True}, recorded_envs=seen_envs, recorded_roots=seen_roots
        ),
    )

    assert report.ok, hooks_e2e.format_text(report)
    assert report.failed == 0
    assert report.skipped == 3  # lead-role-guard cases skipped when absent
    assert report.passed == 22  # includes review_gate_docs_only_pr_create_allow
    assert list(live_home.iterdir()) == []  # zero mutation to caller's live HOME
    assert seen_roots
    # Even with read-only files/dirs planted inside the fixture root, cleanup removes everything (F6).
    assert all(not root.exists() for root in seen_roots)

    for child_env in seen_envs:
        assert "GH_TOKEN" not in child_env
        assert "SAFO_TOKEN" not in child_env
        assert "SAFO_ROLE" not in child_env
        assert "SAFO_RUNNER_STATUS" not in child_env
        assert child_env.get("HOME") != str(live_home)
        # Child TMPDIR is confined to the isolated fixture root, never caller's TMPDIR (F3).
        assert child_env.get("TMPDIR") != str(safe_tmp)
        assert Path(child_env["TMPDIR"]).parent == seen_roots[0]
        # Untrusted and relative PATH entries are stripped (F3).
        path_parts = child_env.get("PATH", "").split(os.pathsep)
        assert "." not in path_parts
        assert str(untrusted_bin) not in path_parts
        assert str(bindir.resolve()) in path_parts

    text_out = "\n".join(hooks_e2e.format_text(report))
    json_out = hooks_e2e.format_json(report)
    assert secret not in text_out
    assert secret not in json_out
    parsed = json.loads(json_out)
    assert parsed["ok"] is True
    assert parsed["summary"]["passed"] == 22
    assert parsed["summary"]["skipped"] == 3


def test_full_e2e_flow_with_lead_role_guard_present(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bindir, safe_tmp = _make_fake_world(tmp_path, monkeypatch, with_lead_guard=True)
    report = hooks_e2e.run_e2e(
        {"PATH": str(bindir), "HOME": str(tmp_path), "TMPDIR": str(safe_tmp)},
        command_dir=str(bindir),
        tools_dir=str(bindir),
        run=_stub_runner(),
    )
    assert report.ok, hooks_e2e.format_text(report)
    assert report.skipped == 0
    assert report.passed == 25


@pytest.mark.parametrize(
    ("override", "expected_failing_case", "with_lead_guard"),
    [
        ({"omit_repo_binding": True}, "session_start_public_repo", False),
        ({"symlink_repo_binding": True}, "session_start_public_repo", False),
        ({"degraded_session_start": True}, "session_start_public_repo", False),
        ({"force_private_allow": True}, "pre_tool_private_repo_cloud_dispatch_deny", False),
        ({"force_public_deny": True}, "pre_tool_public_readonly_dispatch_allow", False),
        ({"degraded_public_allow": True}, "pre_tool_public_readonly_dispatch_allow", False),
        ({"timeout_pre_tool": True}, "pre_tool_public_readonly_dispatch_allow", False),
        ({"cli_invalid_data_class_deny": (0, "allowed", "")}, "cli_invalid_data_class_deny", False),
        # F4: unrelated non-zero exit must FAIL instead of false-passing.
        ({"cli_invalid_data_class_deny": (1, "", "unrelated crash")}, "cli_invalid_data_class_deny", False),
        # F1: shim fail-closed/generic fallback denies must NOT satisfy inner-guard deny cases.
        ({"shim_fallback_on": "safo-pool-guard"}, "pool_guard_hostile_duplicate_class_deny", False),
        ({"shim_fail_closed_on": "safo-rmguard"}, "rmguard_shared_zone_wildcard_deny", False),
        ({"shim_fallback_on": "lead-role-guard"}, "lead_role_guard_lead_write_deny", True),
        ({"shim_fail_closed_on": "safo-guard"}, "pre_tool_private_repo_cloud_dispatch_deny", False),
        # F2: broken review-gate git/receipt inspection fails the positive docs-only allow case.
        ({"break_review_gate_docs": True}, "review_gate_docs_only_pr_create_allow", False),
        # F5: invalid UTF-8 bytes from a hook fail cleanly without crashing.
        ({"invalid_utf8_on": "safo-rmguard"}, "rmguard_safe_bash_allow", False),
        # Strict JSON rejects duplicate object keys in hook stdout.
        ({"duplicate_json_key_on": "safo-rmguard"}, "rmguard_safe_bash_allow", False),
    ],
)
def test_regressions_are_caught_loudly_and_tempdir_still_cleaned(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    override: dict[str, Any],
    expected_failing_case: str,
    with_lead_guard: bool,
) -> None:
    bindir, safe_tmp = _make_fake_world(tmp_path, monkeypatch, with_lead_guard=with_lead_guard)
    seen_roots: list[Path] = []
    report = hooks_e2e.run_e2e(
        {"PATH": str(bindir), "HOME": str(tmp_path), "TMPDIR": str(safe_tmp)},
        command_dir=str(bindir),
        tools_dir=str(bindir) if with_lead_guard else None,
        run=_stub_runner(overrides=override, recorded_roots=seen_roots),
    )
    assert not report.ok
    failed_names = {c.name for c in report.cases if c.status == "FAIL"}
    assert expected_failing_case in failed_names
    assert seen_roots and all(not root.exists() for root in seen_roots)
    # JSON output always stays valid even on invalid UTF-8 / control characters.
    parsed = json.loads(hooks_e2e.format_json(report))
    assert parsed["ok"] is False


def test_doctor_cli_hooks_e2e_json_is_valid_with_double_colons(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bindir, safe_tmp = _make_fake_world(tmp_path, monkeypatch)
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
    code = main(
        ["doctor", "--hooks-e2e", "--json"],
        env={"PATH": str(bindir), "HOME": str(tmp_path), "TMPDIR": str(safe_tmp)},
        out=out,
        err=err,
    )
    assert code == 1
    assert err.getvalue() == ""
    data = json.loads(out.getvalue())
    assert data["ok"] is False
    assert data["summary"]["failed"] >= 1
    failing = next(c for c in data["cases"] if c["status"] == "FAIL")
    assert "\x07" not in failing["stdout_excerpt"]
    assert "::error::" in failing["stdout_excerpt"]


def test_doctor_cli_hooks_e2e_text_exit_0(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bindir, safe_tmp = _make_fake_world(tmp_path, monkeypatch)
    real_run_e2e = hooks_e2e.run_e2e
    monkeypatch.setattr(
        hooks_e2e,
        "run_e2e",
        lambda env, *, command_dir=None, tools_dir=None: real_run_e2e(
            env, command_dir=str(bindir), tools_dir=tools_dir, run=_stub_runner()
        ),
    )
    out, err = io.StringIO(), io.StringIO()
    code = main(
        ["doctor", "--hooks-e2e"],
        env={"PATH": str(bindir), "HOME": str(tmp_path), "TMPDIR": str(safe_tmp)},
        out=out,
        err=err,
    )
    assert code == 0
    assert err.getvalue() == ""
    assert "Hooks E2E: PASS" in out.getvalue()


def test_exec_live_oversize_stdout_is_capped_and_killed(tmp_path: Path) -> None:
    """R2-F1: live execution caps stdout incrementally and kills an oversize child process group."""
    cap = 1024
    out = hooks_e2e._run_bounded_live(
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'x' * 65536)"],
        b"",
        {"PATH": os.defpath, "LC_ALL": "C"},
        tmp_path,
        timeout=5.0,
        cap=cap,
    )
    assert out.returncode is None
    assert out.exec_error == "output exceeded size limit"
    assert len(out.stdout) <= cap


def test_cleanup_tempdir_preserves_hardlinked_file_mode_and_removes_readonly_tree(tmp_path: Path) -> None:
    """R2-F2: cleanup restores directory bits only, never chmodding hardlinked live files."""
    live_file = tmp_path / "live.txt"
    live_file.write_text("live\n", encoding="utf-8")
    live_file.chmod(0o644)

    fixture_root = tmp_path / "fixture"
    ro_dir = fixture_root / "ro-sub"
    ro_dir.mkdir(parents=True, mode=0o700)
    ro_file = ro_dir / "locked.txt"
    ro_file.write_text("locked\n", encoding="utf-8")
    ro_file.chmod(0o400)
    os.link(live_file, ro_dir / "alias.txt")
    ro_dir.chmod(0o500)

    hooks_e2e._cleanup_tempdir(fixture_root)
    assert not fixture_root.exists()
    assert live_file.exists()
    assert stat.S_IMODE(live_file.stat().st_mode) == 0o644


def test_trusted_path_env_fails_closed_when_no_dir_is_trusted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """R2-F3: _trusted_path_env raises ConfigError instead of falling back to unvalidated os.defpath."""
    monkeypatch.setattr(hooks_e2e, "_trusted_dir_with_ancestors", lambda path: False)
    with pytest.raises(ConfigError, match="no trusted directories"):
        hooks_e2e._trusted_path_env({"PATH": str(tmp_path)})


def test_live_installed_hooks_e2e() -> None:
    """Real end-to-end execution against the installed SAFO hook binaries in this Python environment."""
    if os.stat("/").st_uid not in (0, os.geteuid()):
        pytest.skip("unmapped root UID in user-namespace sandbox prevents real safo-agy-hook ancestor trust checks")

    install_dir = Path(sys.executable).parent.resolve()
    if not hooks_e2e._trusted_dir_with_ancestors(install_dir):
        pytest.skip(f"Python install directory {install_dir} fails strict ancestor ownership/mode trust check")
    missing = [name for name in hooks_e2e.CORE_BINARIES if not (install_dir / name).is_file()]
    if missing:
        pytest.skip(f"installed SAFO scripts absent from {install_dir}: {', '.join(missing)}")

    # Verify the temporary fixture dir is isolated and all real SAFO hook binaries pass live.
    env = dict(os.environ)
    env["PATH"] = f"{install_dir}{os.pathsep}{env.get('PATH', os.defpath)}"
    report = hooks_e2e.run_e2e(env, command_dir=str(install_dir))
    assert report.ok, "\n".join(hooks_e2e.format_text(report))
    assert report.failed == 0
    assert report.passed >= 22

    # Verify CLI JSON round-trip end-to-end against real binaries.
    out, err = io.StringIO(), io.StringIO()
    code = main(["doctor", "--hooks-e2e", "--json", "--command-dir", str(install_dir)], env=env, out=out, err=err)
    assert code == 0, out.getvalue() + err.getvalue()
    assert err.getvalue() == ""
    parsed = json.loads(out.getvalue())
    assert parsed["ok"] is True
    assert parsed["summary"]["failed"] == 0
    assert stat.S_ISDIR(install_dir.stat().st_mode)
