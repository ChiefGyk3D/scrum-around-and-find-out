# SPDX-License-Identifier: Apache-2.0
"""PodmanAdapter and offline GYST parity tests for safo-suite (issue #1243)."""

from __future__ import annotations

import fcntl
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest

from safo import heavy, heavy_report, podman, runner_check
from safo.errors import ConfigError

DIGEST_IMAGE = "localhost/safo-gyst@sha256:" + "a" * 64
TAG_IMAGE = "localhost/safo-gyst:2026-12-23"

FAKE_RA_REMOTE = """#!/bin/sh
python3 - "$@" <<'PY'
import json, os, sys
with open(os.environ["FAKE_LOG"], "a") as f:
    env = {k: v for k, v in os.environ.items() if k.startswith("RA_")}
    f.write(json.dumps({"argv": sys.argv[1:], "env": env}) + "\\n")
PY
for a in "$@"; do
  if [ "$a" = "--plan" ]; then echo "PLAN would send"; exit 0; fi
done
echo "remote gyst ran"
exit 0
"""


def _git(cwd: Path, *args: str) -> str:
    env = {
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.com",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.com",
        "PATH": os.environ["PATH"],
        "HOME": os.environ["HOME"],
    }
    done = subprocess.run(  # noqa: S603 - fixed git argv in test helper
        ["git", "-C", str(cwd), *args],  # noqa: S607
        capture_output=True,
        text=True,
        check=True,
        env=env,
    )
    return done.stdout.strip()


@pytest.fixture
def home(_private_home: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    h = _private_home
    (h / ".local" / "share" / "safo-dev" / "agents").mkdir(parents=True)
    monkeypatch.delenv("SAFO_HEAVY_CONFIG", raising=False)
    monkeypatch.delenv("SAFO_PUBLIC_REPOS", raising=False)
    monkeypatch.delenv("SAFO_PUBLIC_OWNERS", raising=False)
    return h


def _make_repo(parent: Path, name: str, remote_url: str | None = None) -> Path:
    r = parent / name
    r.mkdir(parents=True)
    _git(r, "init", "-q", "-b", "main")
    (r / "a.txt").write_text("one\n", encoding="utf-8")
    _git(r, "add", "a.txt")
    _git(r, "commit", "-q", "-m", "init")
    if remote_url:
        _git(r, "remote", "add", "origin", remote_url)
    return r


@pytest.fixture
def fake_remote(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    script = bindir / "ra-remote"
    script.write_text(FAKE_RA_REMOTE, encoding="utf-8")
    script.chmod(0o755)
    log = tmp_path / "fake.jsonl"
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("FAKE_LOG", str(log))
    return log


def _calls(log: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []


def _write_cfg(home: Path, body: str) -> Path:
    path = home / "heavy.yaml"
    path.write_text(body, encoding="utf-8")
    return path


def _suite(capsys: pytest.CaptureFixture[str], *args: str, config: Path | None = None) -> tuple[int, str, str]:
    argv = list(args)
    if config is not None:
        argv = ["--config", str(config), *argv]
    code = heavy.main(argv)
    out = capsys.readouterr()
    return code, out.out, out.err


PODMAN_CFG = f"""\
version: 1
heavy_work:
  enabled: true
  target: runner-ra-remote
  preflight: false
  limits: {{timeout_seconds: 600, cpus: 4, memory: 8g, python: "3.13"}}
  ra_remote: {{host: runner-alias, key: /keys/runner_ed25519, user: ci}}
  podman_image: "{DIGEST_IMAGE}"
  podman:
    pids_limit: 128
    tmpfs_mb: 128
"""


# -- config and image validation ---------------------------------------------------------------------------------


def test_podman_config_accepts_digest_pinned_image_and_defaults_strict(home: Path) -> None:
    cfg = heavy.load_config(_write_cfg(home, PODMAN_CFG))
    assert cfg.podman.image == DIGEST_IMAGE
    assert cfg.podman.pids_limit == 128
    assert cfg.podman.tmpfs_mb == 128
    adapter = heavy.make_adapter(heavy.HeavyConfig(target=heavy.TARGET_LOCAL_PODMAN, podman=cfg.podman))
    assert isinstance(adapter, heavy.PodmanAdapter)
    assert adapter.name == "local-podman" and adapter.local is True


def test_podman_target_refuses_missing_image(home: Path) -> None:
    cfg = heavy.load_config(_write_cfg(home, "version: 1\nheavy_work:\n  target: local-podman\n"))
    with pytest.raises(ConfigError, match="podman_image must be configured"):
        heavy.make_adapter(cfg)


@pytest.mark.parametrize(
    "body",
    [
        f'version: 1\nheavy_work:\n  podman_image: "{TAG_IMAGE}"\n',
        f'version: 1\nheavy_work:\n  podman_image: "{TAG_IMAGE}"\n  podman: {{require_digest: false}}\n',
        f'version: 1\nheavy_work:\n  podman_image: "{DIGEST_IMAGE}"\n  podman: {{require_digest: false}}\n',
        f'version: 1\nheavy_work:\n  podman_image: "{DIGEST_IMAGE}"\n  podman: {{require_digest: true}}\n',
        'version: 1\nheavy_work:\n  podman_image: "localhost/safo-gyst:latest"\n',
        'version: 1\nheavy_work:\n  podman_image: "python"\n',
        'version: 1\nheavy_work:\n  podman_image: "REPLACE-image"\n',
        "version: 1\nheavy_work:\n  podman: {require_digest: 'yes'}\n",
        "version: 1\nheavy_work:\n  podman: {pids_limit: 8}\n",
        "version: 1\nheavy_work:\n  podman: {pids_limit: 5000}\n",
        "version: 1\nheavy_work:\n  podman: {tmpfs_mb: 8}\n",
        "version: 1\nheavy_work:\n  podman: {tmpfs_mb: 5000}\n",
        "version: 1\nheavy_work:\n  podman: {allow_latest: true}\n",
        "version: 1\nheavy_work:\n  podman: {network: pasta}\n",
    ],
)
def test_podman_bad_config_and_untrusted_images_are_refused(home: Path, body: str) -> None:
    with pytest.raises(ConfigError):
        heavy.load_config(_write_cfg(home, body))


def test_podman_require_digest_false_and_mutable_tag_refused_with_exit_2(
    home: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = _make_repo(home / "work", "private-app")
    run_mock = Mock(side_effect=AssertionError("podman.run_isolated must not run for mutable tag config"))
    monkeypatch.setattr(podman, "run_isolated", run_mock)
    body = (
        f'version: 1\nheavy_work:\n  target: local-podman\n  podman_image: "{TAG_IMAGE}"\n'
        "  podman:\n    require_digest: false\n"
    )
    cfg = _write_cfg(home, body)
    code, _, err = _suite(capsys, "--local-podman", str(repo), "--", "pytest", config=cfg)
    assert code == heavy.EXIT_REFUSED
    assert "refused" in err
    run_mock.assert_not_called()


# -- PodmanAdapter execution, security flags, and fail-closed checks ---------------------------------------------


@pytest.mark.parametrize("target_flags", [["--local-podman"], ["--target", "local-podman"]])
def test_local_podman_runs_through_run_isolated_with_offline_hardening_and_zero_secrets(
    home: Path,
    fake_remote: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    target_flags: list[str],
) -> None:
    repo = _make_repo(home / "work", "AI-Shit", "https://github.com/ChiefGyk3D/AI-Shit.git")
    cfg = _write_cfg(home, PODMAN_CFG)
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_secret_value")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws_secret_value")
    monkeypatch.setenv("DOPPLER_TOKEN", "dp_secret_value")
    captured: list[tuple[podman.PodmanConfig, tuple[str, ...]]] = []

    def fake_run_isolated(
        pm_cfg: podman.PodmanConfig, argv: list[str] | tuple[str, ...]
    ) -> subprocess.CompletedProcess[str]:
        captured.append((pm_cfg, tuple(argv)))
        return subprocess.CompletedProcess(
            ["podman"],
            0,
            "1 passed in 0.12s\n::error::forged\n",
            "stderr line\n",
        )

    monkeypatch.setattr(podman, "run_isolated", fake_run_isolated)
    code, out, err = _suite(capsys, *target_flags, str(repo), "--", "pytest", "-q", config=cfg)
    assert code == 0, err
    assert _calls(fake_remote) == []
    assert len(captured) == 1
    pm_cfg, argv = captured[0]
    assert pm_cfg.image == DIGEST_IMAGE
    assert pm_cfg.network == "none"
    assert pm_cfg.allow_network is False
    assert pm_cfg.allow_latest is False
    assert pm_cfg.require_digest is True
    assert dict(pm_cfg.env) == {}
    assert pm_cfg.cpus == 4.0
    assert pm_cfg.memory_mb == 8 * 1024
    assert pm_cfg.pids_limit == 128
    assert pm_cfg.tmpfs_mb == 128
    assert pm_cfg.timeout_s == 600
    assert argv == ("pytest", "-q")
    assert "ghp_secret_value" not in out and "aws_secret_value" not in out and "dp_secret_value" not in out
    assert "::error::forged" not in out and "forged" in out
    assert "summary: 1 passed in 0.12s" in out
    assert "target=local-podman outcome=ok exit=0" in out


def test_local_podman_plan_only_prints_hardened_command_without_invoking_podman(
    home: Path,
    fake_remote: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = _make_repo(home / "work", "dotfiles", "https://github.com/ChiefGyk3D/dotfiles.git")
    cfg = _write_cfg(home, PODMAN_CFG)
    run_mock = Mock(side_effect=AssertionError("run_isolated must not run in --plan-only"))
    preflight_mock = Mock(side_effect=AssertionError("preflight must not run in --plan-only"))
    monkeypatch.setattr(podman, "run_isolated", run_mock)
    monkeypatch.setattr(podman, "preflight", preflight_mock)

    code, out, err = _suite(capsys, "--local-podman", "--plan-only", str(repo), "--", "pytest", config=cfg)
    assert code == 0, err
    assert _calls(fake_remote) == []
    run_mock.assert_not_called()
    preflight_mock.assert_not_called()
    for required_flag in (
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--userns=keep-id",
        "--env-host=false",
        "--default-mounts-file=/dev/null",
        DIGEST_IMAGE,
    ):
        assert required_flag in out
    assert "outcome=plan-only exit=0" in out


def test_local_podman_fails_closed_when_podman_missing_or_unready(
    home: Path,
    fake_remote: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = _make_repo(home / "work", "private-app")
    cfg = _write_cfg(home, PODMAN_CFG)
    monkeypatch.setattr(
        podman,
        "run_isolated",
        Mock(side_effect=podman.PodmanError("trusted system Podman binary missing or not executable")),
    )
    code, _, err = _suite(capsys, "--local-podman", str(repo), "--", "touch", str(home / "ran"), config=cfg)
    assert code == heavy.EXIT_REFUSED
    assert "trusted system Podman binary missing" in err
    assert not (home / "ran").exists()
    assert _calls(fake_remote) == []


@pytest.mark.parametrize(
    "exc",
    [
        podman.PodmanTimeoutError("Podman create timed out"),
        podman.PodmanTimeoutError("Podman inspect timed out"),
        podman.PodmanTimeoutError("Podman run timed out"),
        podman.PodmanError("Podman create timed out"),
        podman.PodmanError("Podman inspect timed out"),
        podman.PodmanError("Podman run timed out"),
    ],
)
def test_local_podman_stage_timeouts_return_124(
    home: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    exc: podman.PodmanError,
) -> None:
    repo = _make_repo(home / "work", "private-app")
    cfg = _write_cfg(home, PODMAN_CFG)
    monkeypatch.setattr(podman, "run_isolated", Mock(side_effect=exc))
    code, out, err = _suite(capsys, "--local-podman", str(repo), "--", "pytest", config=cfg)
    assert code == heavy.EXIT_TIMEOUT
    assert "timed out" in err and "exit=124" in out


def test_local_podman_overall_deadline_exhaustion_maps_to_exit_124(
    home: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = _make_repo(home / "work", "private-app")
    cfg = _write_cfg(home, PODMAN_CFG)
    monkeypatch.setattr(
        podman,
        "preflight",
        Mock(return_value=podman.PodmanStatus("/usr/bin/podman", "5.3.1", True, "v2")),
    )
    clock = iter([100.0, 100.0, 705.0])
    monkeypatch.setattr(time, "monotonic", lambda: next(clock))
    verbs: list[str] = []

    def fake_execute(
        command: list[str],
        timeout: float,
        operation: str,
        config: object = None,
        *,
        on_launch: Any = None,
    ) -> subprocess.CompletedProcess[str]:
        if on_launch is not None:
            on_launch()
        verbs.append(operation)
        if operation == "exists":
            return subprocess.CompletedProcess(command, 1, "", "")
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(podman, "_execute", fake_execute)
    code, out, err = _suite(capsys, "--local-podman", str(repo), "--", "pytest", config=cfg)
    assert code == heavy.EXIT_TIMEOUT
    assert "Podman inspect timed out" in err and "exit=124" in out
    assert verbs == ["create", "kill", "rm", "exists"]


def test_local_podman_respects_local_job_lock(
    home: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = _make_repo(home / "work", "private-app")
    cfg = _write_cfg(home, PODMAN_CFG)
    run_mock = Mock(side_effect=AssertionError("must not run while local lock is held"))
    monkeypatch.setattr(podman, "run_isolated", run_mock)
    logs = heavy.private_dir(heavy.log_dir())
    with (logs / heavy.LOCK_NAME).open("w", encoding="utf-8") as held:
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        code, out, err = _suite(capsys, "--local-podman", str(repo), "--", "pytest", config=cfg)
    assert code == heavy.EXIT_UNAVAILABLE and "another heavy local job" in out + err
    run_mock.assert_not_called()


def test_local_podman_check_respects_local_job_lock(
    home: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = _make_repo(home / "work", "private-app")
    cfg = _write_cfg(home, PODMAN_CFG)
    run_mock = Mock(side_effect=AssertionError("must not launch --check container while local lock is held"))
    monkeypatch.setattr(podman, "run_isolated", run_mock)
    logs = heavy.private_dir(heavy.log_dir())
    with (logs / heavy.LOCK_NAME).open("w", encoding="utf-8") as held:
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        code, out, err = _suite(capsys, "--local-podman", "--check", str(repo), config=cfg)
    assert code == heavy.EXIT_UNAVAILABLE and "another heavy local job" in out + err
    run_mock.assert_not_called()


@pytest.mark.parametrize(
    "args_prefix",
    [
        ["--local-podman", "--with-uncommitted"],
        ["--target", "local-podman", "--with-uncommitted"],
    ],
)
def test_local_podman_refuses_with_uncommitted(
    home: Path,
    fake_remote: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    args_prefix: list[str],
) -> None:
    repo = _make_repo(home / "work", "private-app")
    (repo / "dirty.txt").write_text("dirty\n", encoding="utf-8")
    cfg = _write_cfg(home, PODMAN_CFG)
    run_mock = Mock(side_effect=AssertionError("podman.run_isolated must not run with --with-uncommitted"))
    monkeypatch.setattr(podman, "run_isolated", run_mock)
    code, _, err = _suite(capsys, *args_prefix, str(repo), "--", "pytest", config=cfg)
    assert code == heavy.EXIT_REFUSED
    assert "--with-uncommitted" in err and "local-podman" in err
    run_mock.assert_not_called()
    assert _calls(fake_remote) == []


def test_gyst_private_repo_refuses_with_uncommitted(
    home: Path,
    fake_remote: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SAFO_PUBLIC_OWNERS", "chiefgyk3d")
    repo = _make_repo(home / "work", "AI-Shit", "https://github.com/ChiefGyk3D/AI-Shit.git")
    (repo / "dirty.txt").write_text("dirty\n", encoding="utf-8")
    cfg = _write_cfg(home, PODMAN_CFG)
    run_mock = Mock(side_effect=AssertionError("podman.run_isolated must not run with --with-uncommitted"))
    monkeypatch.setattr(podman, "run_isolated", run_mock)
    code, _, err = _suite(capsys, "--gyst", "python", "--with-uncommitted", str(repo), config=cfg)
    assert code == heavy.EXIT_REFUSED
    assert "--with-uncommitted" in err and "local-podman" in err
    run_mock.assert_not_called()
    assert _calls(fake_remote) == []


def test_local_podman_probe_checks_preflight_and_slot_without_checkout(
    home: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _write_cfg(home, PODMAN_CFG)
    monkeypatch.setattr(
        podman,
        "preflight",
        Mock(return_value=podman.PodmanStatus("/usr/bin/podman", "5.3.1", True, "v2")),
    )
    code, out, _ = _suite(capsys, "--local-podman", "--probe", config=cfg)
    assert code == 0 and "target=local-podman state=ready version=5.3.1" in out
    assert list((home / ".local" / "share" / "safo-dev" / "agents").iterdir()) == []

    monkeypatch.setattr(podman, "preflight", Mock(side_effect=podman.PodmanError("rootless missing")))
    code_down, _, err_down = _suite(capsys, "--local-podman", "--probe", config=cfg)
    assert code_down == heavy.EXIT_UNAVAILABLE and "rootless missing" in err_down


@pytest.mark.parametrize(
    "flags",
    [
        ["--local", "--local-podman"],
        ["--local", "--target", "local-podman"],
        ["--local-podman", "--target", "local"],
        ["--local-podman", "--backend", "laptop"],
        ["--local-podman", "--fetch", "out.xml"],
        ["--target", "bad/name"],
    ],
)
def test_local_podman_conflicting_or_invalid_flags_are_refused(
    home: Path,
    fake_remote: Path,
    capsys: pytest.CaptureFixture[str],
    flags: list[str],
) -> None:
    repo = _make_repo(home / "work", "private-app")
    cfg = _write_cfg(home, PODMAN_CFG)
    code, _, err = _suite(capsys, *flags, str(repo), "--", "true", config=cfg)
    assert code == heavy.EXIT_REFUSED and "refused" in err
    assert _calls(fake_remote) == []


def test_target_ra_remote_refused_when_offload_disabled(
    home: Path,
    fake_remote: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = _make_repo(home / "work", "app")
    cfg = _write_cfg(home, f'version: 1\nheavy_work:\n  enabled: false\n  podman_image: "{DIGEST_IMAGE}"\n')
    code, _, err = _suite(capsys, "--target", "runner-ra-remote", str(repo), "--", "true", config=cfg)
    assert code == heavy.EXIT_REFUSED and "disabled" in err
    assert _calls(fake_remote) == []


# -- GYST parity presets and public/private routing --------------------------------------------------------------


def test_gyst_presets_compose_exact_offline_checks() -> None:
    py_argvs = [c.argv for c in heavy_report.gyst_checks("python")]
    assert py_argvs == [
        ("ruff", "check", "."),
        ("ruff", "format", "--check", "."),
        ("mypy",),
        ("pytest",),
    ]
    bash_argvs = [c.argv for c in heavy_report.gyst_checks("bash")]
    assert bash_argvs == [
        ("shellcheck",),
        ("shfmt", "-d", "."),
    ]
    sec_argvs = [c.argv for c in heavy_report.gyst_checks("security")]
    assert sec_argvs == [
        ("actionlint",),
        ("zizmor", "--offline", ".github/workflows"),
        ("gitleaks", "detect", "--no-git", "--source", "."),
    ]
    all_names = [c.name for c in heavy_report.gyst_checks("all")]
    assert all_names == [
        "ruff-check",
        "ruff-format",
        "mypy",
        "pytest",
        "shellcheck",
        "shfmt",
        "actionlint",
        "zizmor",
        "gitleaks",
    ]
    with pytest.raises(ValueError, match="unknown GYST preset"):
        heavy_report.gyst_checks("bogus")


def test_gyst_public_repo_routes_to_bladerunner_py313_with_plan_only_and_run(
    home: Path,
    fake_remote: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SAFO_PUBLIC_OWNERS", "chiefgyk3d")
    repo = _make_repo(home / "work", "public-app", "https://github.com/ChiefGyk3D/scrum-around-and-find-out.git")
    cfg = _write_cfg(home, PODMAN_CFG)
    run_iso = Mock(side_effect=AssertionError("public repo must not route to PodmanAdapter"))
    monkeypatch.setattr(podman, "run_isolated", run_iso)

    code, out, err = _suite(capsys, "--gyst", "all", "--plan-only", str(repo), config=cfg)
    assert code == 0, err
    assert "repo=public" in out and "target=runner-ra-remote profile=py313" in out
    assert "zizmor --offline .github/workflows" in out
    assert "gitleaks detect --no-git --source ." in out
    assert "PLAN would send" in out
    seen = _calls(fake_remote)
    assert len(seen) == 1 and "--plan" in seen[0]["argv"]
    assert "--profile" in seen[0]["argv"] and seen[0]["argv"][seen[0]["argv"].index("--profile") + 1] == "py313"
    assert "--py" not in seen[0]["argv"]
    run_iso.assert_not_called()

    fake_remote.unlink()
    code_run, out_run, err_run = _suite(capsys, "--gyst", "python", str(repo), config=cfg)
    assert code_run == 0, err_run
    seen_run = _calls(fake_remote)
    assert [("--plan" in c["argv"]) for c in seen_run] == [True, False]
    run_argv = seen_run[1]["argv"]
    cmd = run_argv[run_argv.index("--") + 1 :]
    assert cmd[:2] == ["sh", "-c"]
    assert cmd[3:] == ["safo-gyst", "ruff-check", "ruff-format", "mypy", "pytest"]
    assert "remote gyst ran" in out_run


@pytest.mark.parametrize(
    ("repo_name", "remote_url", "expected_kind"),
    [
        ("AI-Shit", "https://github.com/ChiefGyk3D/AI-Shit.git", "private"),
        ("dotfiles", "https://github.com/ChiefGyk3D/dotfiles.git", "private"),
        ("local-only", None, "unknown"),
    ],
)
def test_gyst_private_and_unknown_repos_route_to_local_podman_offline(
    home: Path,
    fake_remote: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    repo_name: str,
    remote_url: str | None,
    expected_kind: str,
) -> None:
    monkeypatch.setenv("SAFO_PUBLIC_OWNERS", "chiefgyk3d")
    repo = _make_repo(home / "work", repo_name, remote_url)
    cfg = _write_cfg(home, PODMAN_CFG)
    captured: list[tuple[podman.PodmanConfig, tuple[str, ...]]] = []

    def fake_run_isolated(
        pm_cfg: podman.PodmanConfig, argv: list[str] | tuple[str, ...]
    ) -> subprocess.CompletedProcess[str]:
        captured.append((pm_cfg, tuple(argv)))
        return subprocess.CompletedProcess(["podman"], 0, "safo-gyst run gitleaks\n", "")

    monkeypatch.setattr(podman, "run_isolated", fake_run_isolated)

    code_plan, out_plan, err_plan = _suite(capsys, "--gyst", "security", "--plan-only", str(repo), config=cfg)
    assert code_plan == 0, err_plan
    assert f"repo={expected_kind}" in out_plan and "target=local-podman" in out_plan
    assert "--network=none" in out_plan and "outcome=plan-only" in out_plan
    assert _calls(fake_remote) == [] and captured == []

    code_run, out_run, err_run = _suite(capsys, "--gyst", "security", str(repo), config=cfg)
    assert code_run == 0, err_run
    assert _calls(fake_remote) == []
    assert len(captured) == 1
    pm_cfg, argv = captured[0]
    assert pm_cfg.network == "none" and pm_cfg.allow_network is False and dict(pm_cfg.env) == {}
    assert argv[:2] == ("sh", "-c") and argv[3:] == ("safo-gyst", "actionlint", "zizmor", "gitleaks")
    assert "target=local-podman outcome=ok exit=0" in out_run


@pytest.mark.parametrize(
    "target_args",
    [
        ["--target", "runner-ra-remote"],
        ["--local"],
        ["--target", "local"],
    ],
)
@pytest.mark.parametrize(
    ("repo_name", "remote_url"),
    [
        ("AI-Shit", "https://github.com/ChiefGyk3D/AI-Shit.git"),
        ("local-only", None),
    ],
)
def test_gyst_refuses_non_podman_explicit_targets_for_non_public_repos(
    home: Path,
    fake_remote: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    target_args: list[str],
    repo_name: str,
    remote_url: str | None,
) -> None:
    monkeypatch.setenv("SAFO_PUBLIC_OWNERS", "chiefgyk3d")
    repo = _make_repo(home / "work", repo_name, remote_url)
    cfg = _write_cfg(home, PODMAN_CFG)
    stream_mock = Mock(side_effect=AssertionError("adapter stream must not run"))
    run_iso_mock = Mock(side_effect=AssertionError("podman.run_isolated must not run"))
    monkeypatch.setattr(heavy, "stream", stream_mock)
    monkeypatch.setattr(podman, "run_isolated", run_iso_mock)
    code, _, err = _suite(capsys, "--gyst", "python", *target_args, str(repo), config=cfg)
    assert code == heavy.EXIT_REFUSED
    assert "non-public repository" in err and "--local-podman" in err
    assert _calls(fake_remote) == []
    stream_mock.assert_not_called()
    run_iso_mock.assert_not_called()


def test_gyst_private_repo_fails_closed_without_podman_image(
    home: Path,
    fake_remote: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SAFO_PUBLIC_OWNERS", "chiefgyk3d")
    repo = _make_repo(home / "work", "AI-Shit", "https://github.com/ChiefGyk3D/AI-Shit.git")
    cfg = _write_cfg(
        home,
        (
            "version: 1\nheavy_work:\n  enabled: true\n  target: runner-ra-remote\n"
            "  ra_remote: {host: r, key: /k, user: u}\n"
        ),
    )
    code, _, err = _suite(capsys, "--gyst", "python", str(repo), config=cfg)
    assert code == heavy.EXIT_REFUSED and "podman_image must be configured" in err
    assert _calls(fake_remote) == []


@pytest.mark.parametrize(
    "extra",
    [
        ["--gyst", "python", "--probe"],
        ["--gyst", "python", "--check"],
        ["--gyst", "python", "--", "pytest"],
        ["--gyst", "unknown"],
    ],
)
def test_gyst_invalid_cli_combinations_refused(
    home: Path,
    capsys: pytest.CaptureFixture[str],
    extra: list[str],
) -> None:
    cfg = _write_cfg(home, PODMAN_CFG)
    code, _, err = _suite(capsys, *extra, config=cfg)
    assert code == heavy.EXIT_REFUSED and "refused" in err


# -- real POSIX sh execution of GYST_SCRIPT ----------------------------------------------------------------------


def _make_fake_tool(bindir: Path, name: str, log: Path, exit_code: int = 0) -> None:
    tool = bindir / name
    tool.write_text(
        f'#!/bin/sh\nprintf "%s:%s\\n" "{name}" "$*" >> "{log}"\nexit {exit_code}\n',
        encoding="utf-8",
    )
    tool.chmod(0o755)


def test_gyst_script_executes_all_checks_fails_closed_on_missing_and_handles_spaces(tmp_path: Path) -> None:
    work = tmp_path / "repo"
    (work / ".github" / "workflows").mkdir(parents=True)
    (work / "my script.sh").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = tmp_path / "tools.log"
    for tool in ("ruff", "mypy", "pytest", "shellcheck", "shfmt", "actionlint", "zizmor", "gitleaks"):
        _make_fake_tool(bindir, tool, log, exit_code=0)

    env = {"PATH": f"{bindir}:/usr/bin:/bin", "HOME": str(tmp_path)}
    done = subprocess.run(  # noqa: S603 - static GYST_SCRIPT under test
        list(heavy_report.gyst_command("all")),
        cwd=work,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    lines = log.read_text(encoding="utf-8").splitlines()
    assert "ruff:check ." in lines
    assert "ruff:format --check ." in lines
    assert "mypy:" in lines
    assert "pytest:" in lines
    assert "shellcheck:-- ./my script.sh" in lines
    assert "shfmt:-d ." in lines
    assert "actionlint:" in lines
    assert "zizmor:--offline .github/workflows" in lines
    assert "gitleaks:detect --no-git --source ." in lines

    # Missing tool must fail closed (never silently pass).
    (bindir / "gitleaks").unlink()
    missing = subprocess.run(  # noqa: S603
        list(heavy_report.gyst_command("security")),
        cwd=work,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert missing.returncode == 1
    assert "safo-gyst missing gitleaks" in missing.stderr

    # Unknown step must fail closed with exit 2.
    bad_step = subprocess.run(  # noqa: S603
        ["/bin/sh", "-c", heavy_report.GYST_SCRIPT, "safo-gyst", "not-a-step"],
        cwd=work,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert bad_step.returncode == 2
    assert "unknown step" in bad_step.stderr


def test_gyst_script_reports_explicit_skip_when_no_shell_or_workflow_files(tmp_path: Path) -> None:
    work = tmp_path / "empty-repo"
    work.mkdir()
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = tmp_path / "tools.log"
    for tool in ("shellcheck", "shfmt", "actionlint", "zizmor", "gitleaks"):
        _make_fake_tool(bindir, tool, log, exit_code=0)

    env = {"PATH": f"{bindir}:/usr/bin:/bin", "HOME": str(tmp_path)}
    done = subprocess.run(  # noqa: S603
        ["/bin/sh", "-c", heavy_report.GYST_SCRIPT, "safo-gyst", "shellcheck", "actionlint", "zizmor"],
        cwd=work,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert done.returncode == 0
    assert "safo-gyst skip shellcheck (no .sh files)" in done.stdout
    assert "safo-gyst skip actionlint (no .github/workflows)" in done.stdout
    assert "safo-gyst skip zizmor (no .github/workflows)" in done.stdout


# -- runner_check integration ------------------------------------------------------------------------------------


def test_runner_check_recognizes_local_podman_flags_and_config_as_local(home: Path) -> None:
    for cmd in (
        "safo-suite --local-podman . -- pytest",
        "safo-suite --target local-podman . -- pytest",
        "safo-suite --target=local-podman . -- pytest",
        "safo-suite --target local . -- pytest",
        "safo-suite --target=local . -- pytest",
    ):
        hits = runner_check.classify(cmd)
        assert hits and not hits[0].wrapped, f"expected unwrapped local hit for {cmd!r}"

    remote_hits = runner_check.classify("safo-suite --target runner-ra-remote . -- pytest")
    assert remote_hits and remote_hits[0].wrapped

    cfg_dir = home / ".config" / "safo"
    cfg_dir.mkdir(parents=True, mode=0o700)
    (cfg_dir / "heavy.yaml").write_text(
        f'version: 1\nheavy_work:\n  enabled: true\n  target: local-podman\n  podman_image: "{DIGEST_IMAGE}"\n',
        encoding="utf-8",
    )
    assert runner_check._safo_suite_routes_remote({"HOME": str(home)}) is False


def test_gyst_script_passes_posix_sh_syntax_check() -> None:
    done = subprocess.run(
        ["/bin/sh", "-n"],
        input=heavy_report.GYST_SCRIPT,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert done.returncode == 0, done.stderr
