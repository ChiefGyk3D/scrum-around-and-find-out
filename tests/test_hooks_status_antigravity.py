# SPDX-License-Identifier: Apache-2.0
"""Antigravity status inspects configuration without launching the shim."""

import io
import json
import shlex
from pathlib import Path
from typing import Any

import pytest

from safo import agyhook, cli


def status(*args: str) -> str:
    out = io.StringIO()
    assert cli.main(["hooks", "status", *args], out=out, err=io.StringIO()) == 0
    return out.getvalue()


def config(tmp_path: Path) -> dict[str, Any]:
    directory = tmp_path / "test bin"
    directory.mkdir(exist_ok=True)
    for name in ("safo-agy-hook", "safo-guard", "safo-merge-hint"):
        executable = directory / name
        executable.touch()
        executable.chmod(0o700)
    return agyhook.generate_config(command_dir=str(directory))


@pytest.mark.parametrize("name", ["safo-agy-hook", "safo-guard", "safo-merge-hint"])
@pytest.mark.parametrize("state", ["missing", "nonexecutable"])
def test_unavailable_executable(_private_home: Path, tmp_path: Path, name: str, state: str) -> None:
    target = tmp_path / "hooks.json"
    target.write_text(json.dumps(config(tmp_path)))
    executable = tmp_path / "test bin" / name
    if state == "missing":
        executable.unlink()
    else:
        executable.chmod(0o600)
    out = status("--client", "antigravity", "--settings", str(target))
    if name == "safo-merge-hint":
        assert "guard hook: installed" in out
    else:
        assert f"guard hook: missing executable ({name})" in out
        assert "guard hook: installed" not in out
    if name != "safo-guard":
        assert f"merge hint: missing executable ({name})" in out
        assert "merge hint: installed" not in out


def test_relative_commands_use_path(_private_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings = config(tmp_path)
    hook = settings["safo"]["PreToolUse"][0]["hooks"][0]
    words = shlex.split(hook["command"])
    words[0], words[-1] = "safo-agy-hook", "safo-guard"
    hook["command"] = shlex.join(words)
    target = tmp_path / "hooks.json"
    target.write_text(json.dumps(settings))
    args = ("--client", "antigravity", "--settings", str(target))
    monkeypatch.setenv("PATH", str(tmp_path))
    assert "guard hook: missing executable (safo-agy-hook, safo-guard)" in status(*args)
    monkeypatch.setenv("PATH", str(tmp_path / "test bin"))
    assert "guard hook: installed" in status(*args)


def test_relative_commands_use_context_env_path(
    _private_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = config(tmp_path)
    hook = settings["safo"]["PreToolUse"][0]["hooks"][0]
    words = shlex.split(hook["command"])
    words[0], words[-1] = "safo-agy-hook", "safo-guard"
    hook["command"] = shlex.join(words)
    target = tmp_path / "hooks.json"
    target.write_text(json.dumps(settings))
    monkeypatch.setenv("PATH", str(tmp_path))
    out = io.StringIO()
    env = {"HOME": str(_private_home), "PATH": str(tmp_path / "test bin")}
    assert cli.main(["hooks", "status", "--client", "antigravity", "--settings", str(target)], env=env, out=out) == 0
    assert "guard hook: installed" in out.getvalue()


def test_auto_detect_workspace(_private_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SAFO_GUARD_TIMEOUT", "1")
    path = tmp_path / ".agents" / "hooks.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(config(tmp_path)))
    out = status()
    assert "safo-agy-hook" in out and "guard timeout: ok" in out and "merge hint: installed" in out
    assert "20" in out and "25" in out and "MISMATCH" not in out and "absent" not in out
    assert "safo-agy-hook" not in status("--client", "claude")


def test_gemini_status_precedence(_private_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    claude = _private_home / ".claude/settings.json"
    claude.parent.mkdir(exist_ok=True)
    claude.write_text("{}")
    gemini = _private_home / ".gemini/config"
    for path in (
        gemini / "plugins/safo/hooks.json",
        gemini / "hooks.json",
        _private_home / ".gemini/antigravity-cli/hooks.json",
        _private_home / ".agents/hooks.json",
        tmp_path / ".agents/hooks.json",
    ):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(config(tmp_path)))
        out = status()
        assert "guard timeout: ok" in out and "client: claude" in out
        assert "guard timeout: ok" in status("--client", "antigravity")
        path.write_text("{}")
        assert "guard timeout: ok" not in status()


def test_antigravity_cli_hooks_json_detected_without_claude_settings(
    _private_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    path = _private_home / ".gemini/antigravity-cli/hooks.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(config(tmp_path)))
    out = status()
    assert "client: antigravity" in out
    assert "guard hook: installed (safo-agy-hook, safo-guard)" in out
    assert "guard hook: absent" not in out
    assert "client: claude" not in out


def test_home_and_explicit_override(_private_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    monkeypatch.chdir(workspace)
    target = Path.home() / ".agents" / "hooks.json"
    target.parent.mkdir(exist_ok=True)
    target.write_text(json.dumps(config(tmp_path)))
    assert "guard timeout: ok" in status("--client", "antigravity")
    custom = workspace / "custom.json"
    custom.write_text("{}")
    assert "guard hook: absent" in status("--client", "antigravity", "--settings", str(custom))


@pytest.mark.parametrize("outer", [20, 19, None, True, "25"])
def test_invalid_outer(_private_home: Path, tmp_path: Path, outer: object) -> None:
    settings = config(tmp_path)
    settings["safo"]["PreToolUse"][0]["hooks"][0]["timeout"] = outer
    target = tmp_path / "hooks.json"
    target.write_text(json.dumps(settings))
    assert "guard timeout: MISMATCH" in status("--settings", str(target))


@pytest.mark.parametrize("replacement", ["--timeout nan", "--timeout=130", "--timeout 20 --invalid"])
def test_invalid_shim(_private_home: Path, tmp_path: Path, replacement: str) -> None:
    target = tmp_path / "custom.json"
    target.write_text(json.dumps(config(tmp_path)).replace("--timeout 20", replacement))
    out = status("--client", "antigravity", "--settings", str(target))
    assert "guard timeout: ok" not in out and "invalid" in out


def test_both_clients_and_custom_namespace(
    _private_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    path = tmp_path / ".agents" / "hooks.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps({"custom": config(tmp_path)["safo"]}))
    claude = Path.home() / ".claude" / "settings.json"
    claude.parent.mkdir(exist_ok=True)
    claude.write_text("{}")
    both = status()
    assert "client: antigravity" in both and "client: claude" in both
    assert "guard timeout: ok" in both and "guard hook: absent" in both
    assert "absent" not in status("--client", "antigravity")
    assert "safo-agy-hook" not in status("--client", "claude")


def test_non_guard_timeout_checked(_private_home: Path, tmp_path: Path) -> None:
    settings = config(tmp_path)
    settings["safo"]["Stop"][0]["timeout"] = 8
    target = tmp_path / "hooks.json"
    target.write_text(json.dumps(settings))
    assert "MISMATCH" in status("--settings", str(target))


@pytest.mark.parametrize("name", ["safo-agy-hook", "safo-guard", "safo-merge-hint"])
@pytest.mark.parametrize("trusted", [False, True])
def test_executable_symlink(
    _private_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, trusted: bool
) -> None:
    import sys

    settings = tmp_path / "hooks.json"
    settings.write_text(json.dumps(config(tmp_path)))
    prefix = tmp_path / "venv"
    monkeypatch.setattr(sys, "prefix", str(prefix))
    target = (prefix if trusted else tmp_path / "elsewhere") / "bin" / name
    target.parent.mkdir(parents=True)
    target.touch(mode=0o700)
    executable = tmp_path / "test bin" / name
    executable.unlink()
    executable.symlink_to(target)
    out = status("--client", "antigravity", "--settings", str(settings))
    label = "merge hint" if name == "safo-merge-hint" else "guard hook"
    expected = "installed" if trusted else f"missing executable ({name})"
    assert f"{label}: {expected}" in out
