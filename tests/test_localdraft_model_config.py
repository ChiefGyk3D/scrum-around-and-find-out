# SPDX-License-Identifier: Apache-2.0
"""Model selection and prompt budgets for safo-draft (#1277)."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from safo import localdraft
from test_localdraft import Env

CUSTOM = "custom-v2:12b"


@pytest.fixture
def cli(tmp_path: Path) -> Env:
    return Env(tmp_path)


@pytest.mark.parametrize("command", ["issue", "pr", "comment", "ci-log", "board-drift"])
@pytest.mark.parametrize("source", ["default", "shared", "empty-flag", "empty-specific", "specific", "flag"])
def test_model_precedence(cli: Env, command: str, source: str) -> None:
    if command in ("ci-log", "board-drift"):
        argv = ["digest", command]
        stdin = "error: build failed\n" if command == "ci-log" else "DRIFT o/r#14 missing Epic\n"
        key, other, expected = "SAFO_DIGEST_MODEL", "SAFO_DRAFT_MODEL", "qwen3.5:4b"
        status = 0
    else:
        argv = [command, "write a note", "--repo", "o/r"]
        argv += ["--number", "3"] if command == "comment" else ["--title", "Test"]
        if command == "issue":
            argv += ["--epic", "1"]
        stdin = "n\n"
        key, other, expected = "SAFO_DRAFT_MODEL", "SAFO_DIGEST_MODEL", "gemma4:12b"
        status = localdraft.EXIT_DECLINED

    cli.env[other] = "wrong-task"
    if source != "default":
        cli.env["LLM_LOCAL_MODEL"] = expected = "shared"
    if source == "empty-flag":
        argv += ["--model", ""]
    if source == "empty-specific":
        cli.env[key] = ""
    if source in ("specific", "flag"):
        cli.env[key] = expected = "specific"
    if source == "flag":
        argv += ["--model", CUSTOM]
        expected = CUSTOM

    code, _, err = cli.run(argv, stdin=stdin)
    assert code == status, err
    assert f"--model {expected} --wait" in cli.read("llm.args")
    assert cli.metrics()[-1]["model"] == expected


@pytest.mark.parametrize("digest", [True, False])
@pytest.mark.parametrize("source", ["flag", "specific", "shared"])
@pytest.mark.parametrize("value", ["-option", "two words", " padded", "tag\n", "tag\x01", "a..b", "x" * 129])
def test_invalid_model_never_spawns(
    cli: Env, monkeypatch: pytest.MonkeyPatch, digest: bool, source: str, value: str
) -> None:
    argv = ["digest", "ci-log"] if digest else ["comment", "note", "--repo", "o/r", "--number", "1"]
    if source == "flag":
        argv.append(f"--model={value}")
    else:
        key = "SAFO_DIGEST_MODEL" if digest else "SAFO_DRAFT_MODEL"
        cli.env[key if source == "specific" else "LLM_LOCAL_MODEL"] = value
    monkeypatch.setattr(localdraft, "_spawn", lambda *a, **kw: pytest.fail("invalid model reached spawn"))
    code, _, err = cli.run(argv, stdin="error: build failed\n")
    assert code == 2, err
    assert "model" in err.lower()


def config(tmp_path: Path, *windows: int | None) -> dict[str, str]:
    base = tmp_path / "base.yaml"
    base.write_bytes((Path(__file__).parents[1] / "agents.yaml").read_bytes())
    base.chmod(0o600)
    overlay = tmp_path / "overlay.yaml"
    endpoints = [
        {
            "id": f"instance-{i}",
            "backend": "llama-swap",
            "url": f"http://127.0.0.1:{9000 + i}",
            "roles": ["general", "embedding"],
            "models": [CUSTOM],
            "num_ctx_max": 131072,
            "loaded_num_ctx": {CUSTOM: window} if window is not None else {},
        }
        for i, window in enumerate(windows)
    ]
    overlay.write_text(yaml.safe_dump({"agents": {"ollama": {"endpoints": endpoints}}}))
    overlay.chmod(0o600)
    return {"HOME": str(tmp_path), "SAFO_AGENTS": str(base), "SAFO_AGENTS_LOCAL": str(overlay)}


@pytest.mark.parametrize("windows", [(65536,), (131072, 65536, 98304)])
def test_trusted_merged_context_uses_smallest_pin(tmp_path: Path, windows: tuple[int, ...]) -> None:
    env = config(tmp_path, *windows)
    assert localdraft._loaded_context(CUSTOM, env) == 65536
    assert localdraft._loaded_context("other", env) == 8192


@pytest.mark.parametrize("key", ["SAFO_AGENTS", "SAFO_AGENTS_LOCAL"])
@pytest.mark.parametrize("problem", ["missing", "invalid", "symlink", "group-writable"])
def test_unavailable_context_falls_back(tmp_path: Path, key: str, problem: str) -> None:
    env = config(tmp_path, 65536)
    path = Path(env[key])
    if problem == "missing":
        path.unlink()
    elif problem == "invalid":
        path.write_text("agents: [")
    elif problem == "symlink":
        target = path.rename(path.with_suffix(".target"))
        path.symlink_to(target)
    else:
        path.chmod(0o620)
    assert localdraft._loaded_context(CUSTOM, env) == 8192


def test_omitted_pin_does_not_use_endpoint_cap(tmp_path: Path) -> None:
    assert localdraft._loaded_context(CUSTOM, config(tmp_path, None)) == 8192


def test_mixed_pinned_and_unpinned_endpoints_fail_closed(tmp_path: Path) -> None:
    assert localdraft._loaded_context(CUSTOM, config(tmp_path, 65536, None)) == 8192
    assert localdraft._loaded_context(CUSTOM, config(tmp_path, None, 65536)) == 8192


def test_broken_config_fails_closed_even_for_builtin_large_model(tmp_path: Path) -> None:
    env = config(tmp_path, 65536)
    Path(env["SAFO_AGENTS_LOCAL"]).write_text("agents: [")
    assert localdraft._loaded_context("gemma4:12b", env) == 8192


def test_absent_default_config_keeps_builtin_window(tmp_path: Path) -> None:
    assert localdraft._loaded_context("gemma4:12b", {"HOME": str(tmp_path)}) == 131072
    assert localdraft._loaded_context(CUSTOM, {"HOME": str(tmp_path)}) == 8192


@pytest.mark.parametrize("key", ["SAFO_AGENTS", "SAFO_AGENTS_LOCAL"])
def test_relative_config_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, key: str) -> None:
    env = config(tmp_path, 65536)
    monkeypatch.chdir(tmp_path)
    env[key] = Path(env[key]).name
    assert localdraft._loaded_context(CUSTOM, env) == 8192


def test_context_does_not_search_current_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env = config(tmp_path, 65536)
    Path(env["SAFO_AGENTS"]).rename(tmp_path / "agents.yaml")
    Path(env["SAFO_AGENTS_LOCAL"]).rename(tmp_path / "agents.local.yaml")
    monkeypatch.chdir(tmp_path)
    assert localdraft._loaded_context(CUSTOM, {"HOME": str(tmp_path / "home")}) == 8192


@pytest.mark.parametrize("digest", [False, True])
def test_cli_guard_uses_custom_window(cli: Env, tmp_path: Path, digest: bool) -> None:
    payload = "a" * 10000
    if digest:
        argv = ["digest", "ci-log"]
        stdin = f"error: {payload}\n"
        status = 0
    else:
        argv = ["comment", payload, "--repo", "o/r", "--number", "1"]
        stdin = "n\n"
        status = localdraft.EXIT_DECLINED
    cli.env["LLM_LOCAL_MODEL"] = CUSTOM
    code, _, err = cli.run(argv, stdin=stdin)
    assert code == 2 and "exceeds loaded context 8192" in err
    assert not cli.read("llm.args")

    cli.env.update(config(tmp_path, 65536))
    code, _, err = cli.run(argv, stdin=stdin)
    assert code == status, err
    assert f"--model {CUSTOM} --wait" in cli.read("llm.args")


def test_default_agents_paths_under_home(tmp_path: Path) -> None:
    env = config(tmp_path, 65536)
    directory = tmp_path / ".config" / "safo"
    directory.mkdir(parents=True)
    Path(env.pop("SAFO_AGENTS")).rename(directory / "agents.yaml")
    Path(env.pop("SAFO_AGENTS_LOCAL")).rename(directory / "agents.local.yaml")
    assert localdraft._loaded_context(CUSTOM, env) == 65536
