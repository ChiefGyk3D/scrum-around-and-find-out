# SPDX-License-Identifier: Apache-2.0
"""The per-machine heavy-work mode (#1356), the shared helper and safo doctor: one answer for every consumer.
A machine configured for local work is never reported as a runner outage; anything that cannot be trusted is
invalid (visible), never quietly local. data_class rules are not touched by any of it."""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path

import pytest

from machineoffloaddata import BAD_BODIES, LOCAL_DISABLED, LOCAL_TARGET, REMOTE, env_for, put_heavy
from safo import heavy
from safo.errors import ConfigError
from safo.modes import doctor as doctor_mode

# -- the shared helper --------------------------------------------------------------------------------------------


def test_no_file_is_remote_the_documented_default(_private_home: Path) -> None:
    found = heavy.machine_offload(env_for(_private_home))
    assert (found.mode, found.source, found.remote) == (heavy.MODE_REMOTE, heavy.MODE_SOURCE_DEFAULT, True)
    assert found.config == heavy.HeavyConfig() and not found.local and not found.invalid
    assert heavy.machine_offload_mode(env_for(_private_home)) == "remote"


@pytest.mark.parametrize(
    "body", [LOCAL_DISABLED, LOCAL_TARGET, LOCAL_DISABLED.replace("false", "false\n  target: local")]
)
def test_enabled_false_or_target_local_is_local(_private_home: Path, body: str) -> None:
    put_heavy(_private_home, body)
    found = heavy.machine_offload(env_for(_private_home))
    assert (found.mode, found.source, found.local) == (heavy.MODE_LOCAL, heavy.MODE_SOURCE_FILE, True)
    assert found.detail == "" and found.config is not None


def test_an_enabled_runner_file_is_remote(_private_home: Path) -> None:
    put_heavy(_private_home, REMOTE)
    assert heavy.machine_offload_mode(env_for(_private_home)) == "remote"


def test_env_override_local_and_remote(_private_home: Path) -> None:
    assert heavy.machine_offload(env_for(_private_home, SAFO_HEAVY_MODE="local")).mode == "local"
    assert heavy.machine_offload(env_for(_private_home, SAFO_HEAVY_MODE="local")).source == "SAFO_HEAVY_MODE"
    put_heavy(_private_home, LOCAL_DISABLED)
    assert heavy.machine_offload(env_for(_private_home)).mode == "local"
    assert heavy.machine_offload(env_for(_private_home, SAFO_HEAVY_MODE="remote")).mode == "remote"
    put_heavy(_private_home, REMOTE)
    assert heavy.machine_offload(env_for(_private_home, SAFO_HEAVY_MODE="local")).mode == "local"


def test_empty_override_is_ignored(_private_home: Path) -> None:
    put_heavy(_private_home, LOCAL_DISABLED)
    assert heavy.machine_offload(env_for(_private_home, SAFO_HEAVY_MODE="")).mode == "local"


@pytest.mark.parametrize("value", ["LOCAL", " local", "local ", "yes", "off", "1", "remote\n", "../local"])
def test_a_bad_override_is_invalid_and_never_local(_private_home: Path, value: str) -> None:
    put_heavy(_private_home, LOCAL_DISABLED)
    found = heavy.machine_offload(env_for(_private_home, SAFO_HEAVY_MODE=value))
    assert found.invalid and not found.local and found.config is None
    assert "SAFO_HEAVY_MODE" in found.detail and "../" not in found.detail


@pytest.mark.parametrize("body", BAD_BODIES)
def test_malformed_or_unknown_files_are_invalid_never_local(_private_home: Path, body: str) -> None:
    put_heavy(_private_home, body)
    found = heavy.machine_offload(env_for(_private_home))
    assert found.invalid and not found.local and not found.remote and found.config is None
    assert found.source == heavy.MODE_SOURCE_FILE and found.detail
    assert "\n" not in found.detail and len(found.detail) <= heavy.MAX_MODE_DETAIL_CHARS


def test_non_utf8_and_oversize_files_are_invalid(_private_home: Path) -> None:
    put_heavy(_private_home, b"\xff\xfe version: 1\n")
    assert heavy.machine_offload(env_for(_private_home)).invalid
    put_heavy(_private_home, "version: 1\n# " + "x" * (heavy.MAX_CONFIG_BYTES + 10) + "\n")
    assert heavy.machine_offload(env_for(_private_home)).invalid


@pytest.mark.parametrize("override", ["local", "remote"])
def test_an_untrusted_file_beats_a_valid_override(_private_home: Path, override: str) -> None:
    put_heavy(_private_home, BAD_BODIES[0])
    found = heavy.machine_offload(env_for(_private_home, SAFO_HEAVY_MODE=override))
    assert found.invalid and not found.local


def test_a_symlinked_heavy_yaml_is_invalid(_private_home: Path, tmp_path: Path) -> None:
    real = tmp_path / "real-heavy.yaml"
    real.write_text(LOCAL_DISABLED)
    real.chmod(0o600)
    folder = _private_home / ".config" / "safo"
    folder.mkdir(parents=True, mode=0o700)
    (folder / "heavy.yaml").symlink_to(real)
    found = heavy.machine_offload(env_for(_private_home))
    assert found.invalid and not found.local


def test_a_symlinked_config_directory_is_invalid(_private_home: Path, tmp_path: Path) -> None:
    other = tmp_path / "other-safo"
    other.mkdir(mode=0o700)
    (other / "heavy.yaml").write_text(LOCAL_DISABLED)
    (other / "heavy.yaml").chmod(0o600)
    (_private_home / ".config").mkdir(mode=0o700)
    (_private_home / ".config" / "safo").symlink_to(other)
    assert heavy.machine_offload(env_for(_private_home)).invalid


@pytest.mark.parametrize("mode", [0o660, 0o606, 0o666, 0o622, 0o602])
def test_a_group_or_world_writable_file_is_invalid(_private_home: Path, mode: int) -> None:
    put_heavy(_private_home, LOCAL_DISABLED, mode=mode)
    found = heavy.machine_offload(env_for(_private_home))
    assert found.invalid and not found.local


def test_a_world_writable_config_directory_is_invalid(_private_home: Path) -> None:
    path = put_heavy(_private_home, LOCAL_DISABLED)
    path.parent.chmod(0o777)
    try:
        found = heavy.machine_offload(env_for(_private_home))
    finally:
        path.parent.chmod(0o700)
    assert found.invalid and not found.local


def test_a_foreign_owned_file_is_invalid(_private_home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    put_heavy(_private_home, LOCAL_DISABLED)
    real = os.geteuid()
    monkeypatch.setattr("safo.trust.os.geteuid", lambda: real + 1)
    found = heavy.machine_offload(env_for(_private_home))
    assert found.invalid and not found.local


def test_a_named_config_must_exist_and_validate_but_cannot_make_the_machine_local(
    _private_home: Path, tmp_path: Path
) -> None:
    missing = env_for(_private_home, SAFO_HEAVY_CONFIG=str(tmp_path / "nope.yaml"))
    assert heavy.machine_offload(missing).invalid
    named = _private_home / "named.yaml"
    named.write_text(LOCAL_TARGET)
    named.chmod(0o600)
    named_env = env_for(_private_home, SAFO_HEAVY_CONFIG=str(named))
    # An exported SAFO_HEAVY_CONFIG is invisible to the PreToolUse guard: it may not move the machine to local.
    assert heavy.machine_offload(named_env).mode == "remote"
    put_heavy(_private_home, LOCAL_DISABLED)
    assert heavy.machine_offload(named_env).local, "the default trusted file already says local"
    named.write_text(BAD_BODIES[0])
    assert heavy.machine_offload(named_env).invalid, "an invalid named file wins"
    named.write_text(REMOTE)
    assert heavy.machine_offload(named_env).local, "a remote-direction named file does not undo the default file"
    put_heavy(_private_home, BAD_BODIES[3])
    assert heavy.machine_offload(named_env).invalid, "a broken default is never skipped"


def test_the_process_environment_is_never_consulted(_private_home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    put_heavy(_private_home, LOCAL_DISABLED)
    monkeypatch.setenv("HOME", str(_private_home))
    monkeypatch.setenv("SAFO_HEAVY_MODE", "local")
    assert heavy.machine_offload({}).mode == "remote"
    assert heavy.machine_offload({"HOME": "relative/home"}).mode == "remote"
    assert heavy.machine_offload({"HOME": ""}).mode == "remote"


def test_an_unreadable_file_error_is_reported_not_raised(_private_home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(env: Mapping[str, str]) -> heavy.HeavyConfig:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(heavy, "load_config_for_env", boom)
    found = heavy.machine_offload(env_for(_private_home))
    assert found.invalid and "Permission denied" in found.detail


# -- safo doctor --------------------------------------------------------------------------------------------------


def test_doctor_report_local_remote_and_invalid(_private_home: Path) -> None:
    lines, ok = doctor_mode.heavy_mode_report(env_for(_private_home))
    assert ok and lines[0].startswith("Heavy-work offload: remote mode")
    put_heavy(_private_home, LOCAL_DISABLED)
    lines, ok = doctor_mode.heavy_mode_report(env_for(_private_home))
    assert ok and lines[0].startswith("Heavy-work offload: local mode (heavy.yaml)")
    assert "no outage alarm" in lines[0] and "FAIL" not in lines[0]
    put_heavy(_private_home, BAD_BODIES[3])
    lines, ok = doctor_mode.heavy_mode_report(env_for(_private_home))
    assert not ok and lines[0].startswith("FAIL: heavy-work config:") and "not applied" in lines[0]
    lines, ok = doctor_mode.heavy_mode_report(env_for(_private_home), limited=True)
    assert not ok and lines[0].startswith("FAIL: heavy-work config:"), "a known-bad file is a failure even in a sandbox"


def test_doctor_only_a_permission_denied_lookup_may_stay_unverified_in_a_sandbox(
    _private_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def denied(target: Path) -> bool:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(heavy, "_default_config_present", denied)
    found = heavy.machine_offload(env_for(_private_home))
    assert found.invalid and found.unreadable and not found.local
    lines, ok = doctor_mode.heavy_mode_report(env_for(_private_home), limited=True)
    assert ok and lines[0].startswith("Heavy-work offload: unverified in this sandbox")
    lines, ok = doctor_mode.heavy_mode_report(env_for(_private_home))
    assert not ok and lines[0].startswith("FAIL: heavy-work config:")


@pytest.mark.parametrize("shape", ["dangling-safo-link", "config-is-a-file", "safo-is-a-file", "dangling-config-link"])
def test_a_hidden_default_config_is_invalid_not_the_remote_default(_private_home: Path, shape: str) -> None:
    config = _private_home / ".config"
    if shape == "dangling-safo-link":
        config.mkdir(mode=0o700)
        (config / "safo").symlink_to(_private_home / "nowhere")
    elif shape == "config-is-a-file":
        config.write_text("x")
    elif shape == "safo-is-a-file":
        config.mkdir(mode=0o700)
        (config / "safo").write_text("x")
    else:
        config.symlink_to(_private_home / "nowhere")
    found = heavy.machine_offload(env_for(_private_home))
    assert found.invalid and not found.local and not found.remote, shape
    with pytest.raises(OSError if shape.endswith("-file") or shape == "config-is-a-file" else ConfigError):
        heavy.load_config_for_env(env_for(_private_home))


def test_a_genuinely_missing_config_folder_is_still_the_remote_default(_private_home: Path) -> None:
    assert heavy.machine_offload(env_for(_private_home)).mode == "remote"
    (_private_home / ".config").mkdir(mode=0o700)
    assert heavy.machine_offload(env_for(_private_home)).mode == "remote"
    (_private_home / ".config" / "safo").mkdir(mode=0o700)
    assert heavy.machine_offload(env_for(_private_home)).mode == "remote"
    assert heavy.load_config(None) == heavy.HeavyConfig()


def test_doctor_says_an_env_local_machine_still_needs_the_file_or_the_flag_for_safo_suite(_private_home: Path) -> None:
    lines, ok = doctor_mode.heavy_mode_report(env_for(_private_home, SAFO_HEAVY_MODE="local"))
    assert ok and "local mode (SAFO_HEAVY_MODE)" in lines[0]
    assert "safo-suite itself still needs heavy.yaml (enabled: false) or --local" in lines[0]
    put_heavy(_private_home, LOCAL_DISABLED)
    lines, _ = doctor_mode.heavy_mode_report(env_for(_private_home))
    assert "safo-suite itself" not in lines[0]


def test_doctor_report_survives_a_crashing_check(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(env: Mapping[str, str]) -> heavy.MachineOffload:
        raise RuntimeError("boom")

    monkeypatch.setattr(heavy, "machine_offload", boom)
    lines, ok = doctor_mode.heavy_mode_report({})
    assert not ok and lines[0].startswith("FAIL: heavy-work mode")
