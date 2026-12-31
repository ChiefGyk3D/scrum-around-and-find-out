# SPDX-License-Identifier: Apache-2.0
"""The per-machine heavy-work mode (#1356) in the SessionStart runner probe, session message and hooks status: a
local machine is never probed and never prompted about an outage; an untrusted heavy.yaml fails closed, visibly."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from hooksdata import agents_file, hooks
from machineoffloaddata import (
    BAD_BODIES,
    LOCAL_DISABLED,
    LOCAL_TARGET,
    REMOTE,
    env_for,
    marker_script,
    put_heavy,
)
from safo import hooks as safo_hooks


@pytest.mark.parametrize("body", [LOCAL_DISABLED, LOCAL_TARGET])
def test_probe_skips_a_local_machine_and_never_runs_the_status_command(
    _private_home: Path, tmp_path: Path, body: str
) -> None:
    put_heavy(_private_home, body)
    script, marker = marker_script(tmp_path)
    state, details = safo_hooks.probe_runner_detail(env_for(_private_home, SAFO_RUNNER_STATUS=script))
    assert (state, details) == (safo_hooks.RUNNER_LOCAL, [])
    assert not marker.exists()
    assert safo_hooks.runner_status(env_for(_private_home, SAFO_RUNNER_STATUS=script)) == safo_hooks.RUNNER_LOCAL


def test_probe_honors_the_env_override(_private_home: Path, tmp_path: Path) -> None:
    script, marker = marker_script(tmp_path)
    state, _ = safo_hooks.probe_runner_detail(
        env_for(_private_home, SAFO_RUNNER_STATUS=script, SAFO_HEAVY_MODE="local")
    )
    assert state == safo_hooks.RUNNER_LOCAL and not marker.exists()
    put_heavy(_private_home, LOCAL_DISABLED)
    state, _ = safo_hooks.probe_runner_detail(
        env_for(_private_home, SAFO_RUNNER_STATUS=script, SAFO_HEAVY_MODE="remote")
    )
    assert state == safo_hooks.RUNNER_DOWN and marker.exists()


def test_probe_without_a_heavy_yaml_is_unchanged(_private_home: Path, tmp_path: Path) -> None:
    script, marker = marker_script(tmp_path, 1)
    state, _ = safo_hooks.probe_runner_detail(env_for(_private_home, SAFO_RUNNER_STATUS=script))
    assert state == safo_hooks.RUNNER_DOWN and marker.exists()
    ok_script, _ = marker_script(tmp_path, 0)
    assert (
        safo_hooks.probe_runner_detail(env_for(_private_home, SAFO_RUNNER_STATUS=ok_script))[0] == safo_hooks.RUNNER_OK
    )
    assert safo_hooks.probe_runner_detail(env_for(_private_home))[0] == safo_hooks.RUNNER_NA


def test_a_remote_heavy_yaml_still_probes(_private_home: Path, tmp_path: Path) -> None:
    put_heavy(_private_home, REMOTE)
    script, marker = marker_script(tmp_path, 1)
    assert (
        safo_hooks.probe_runner_detail(env_for(_private_home, SAFO_RUNNER_STATUS=script))[0] == safo_hooks.RUNNER_DOWN
    )
    assert marker.exists()


@pytest.mark.parametrize("body", BAD_BODIES)
def test_an_untrusted_heavy_yaml_does_not_switch_probing_off(_private_home: Path, tmp_path: Path, body: str) -> None:
    put_heavy(_private_home, body)
    script, marker = marker_script(tmp_path, 1)
    state, _ = safo_hooks.probe_runner_detail(env_for(_private_home, SAFO_RUNNER_STATUS=script))
    assert state == safo_hooks.RUNNER_DOWN and marker.exists()


def test_a_writable_heavy_yaml_does_not_switch_probing_off(_private_home: Path, tmp_path: Path) -> None:
    put_heavy(_private_home, LOCAL_DISABLED, mode=0o666)
    script, marker = marker_script(tmp_path, 1)
    state, _ = safo_hooks.probe_runner_detail(env_for(_private_home, SAFO_RUNNER_STATUS=script))
    assert state == safo_hooks.RUNNER_DOWN and marker.exists()


def test_local_mode_skips_the_auto_probe_of_ra_remote(_private_home: Path, tmp_path: Path) -> None:
    be_dir = _private_home / ".config" / "ra-remote" / "backends"
    be_dir.mkdir(parents=True, mode=0o700)
    (_private_home / ".config").chmod(0o700)
    (_private_home / ".config" / "ra-remote").chmod(0o700)
    order = be_dir / "order"
    order.write_text("laptop\n", encoding="utf-8")
    order.chmod(0o600)
    bindir = tmp_path / "rabin"
    bindir.mkdir(mode=0o700)
    marker = tmp_path / "ra-ran"
    fake_ra = bindir / "ra-remote"
    fake_ra.write_text(f"#!/bin/sh\n: > '{marker}'\nexit 255\n")
    fake_ra.chmod(0o700)
    env = env_for(_private_home, PATH=str(bindir))
    assert safo_hooks.probe_runner_detail(env)[0] == safo_hooks.RUNNER_DOWN and marker.exists()
    marker.unlink()
    put_heavy(_private_home, LOCAL_DISABLED)
    assert safo_hooks.probe_runner_detail(env) == (safo_hooks.RUNNER_LOCAL, [])
    assert not marker.exists()


def test_runner_message_for_local_mode_is_informational() -> None:
    text = safo_hooks.runner_message(safo_hooks.RUNNER_LOCAL)
    assert text.startswith("Runner: not probed") and "local heavy-work mode" in text
    assert "NOT SEEN" not in text and "Yes, No, Try again, Troubleshoot" not in text and "\u2014" not in text


def test_session_message_with_local_runner_has_no_outage_prompt() -> None:
    from agentsdata import agents_dict
    from safo.agentsfile import parse_agents

    doc = parse_agents(agents_dict())
    message = safo_hooks.session_message(doc, {"reachable": True}, safo_hooks.RUNNER_LOCAL)
    assert "Runner: not probed" in message and "NOT SEEN" not in message
    down = safo_hooks.session_message(doc, {"reachable": True}, safo_hooks.RUNNER_DOWN)
    assert "Runner: NOT SEEN" in down
    noted = safo_hooks.session_message(doc, {"reachable": True}, heavy_notice="Heavy-work config: INVALID (x)\x1b[31m")
    assert "Heavy-work config: INVALID (x)" in noted and "\x1b" not in noted and "\n" not in noted


def test_heavy_mode_notice_explains_probe_only_overrides_and_invalid_config(_private_home: Path) -> None:
    assert safo_hooks.heavy_mode_notice(env_for(_private_home)) == ""
    override = env_for(_private_home, SAFO_HEAVY_MODE="local")
    assert "only silences runner probes" in safo_hooks.heavy_mode_notice(override)
    put_heavy(_private_home, LOCAL_DISABLED)
    assert safo_hooks.heavy_mode_notice(env_for(_private_home)) == ""
    assert safo_hooks.heavy_mode_notice(override) == ""
    put_heavy(_private_home, "version: 1\nheavy_work:\n  enabled: SECRET-TEXT-NOT-A-BOOL\n")
    notice = safo_hooks.heavy_mode_notice(env_for(_private_home))
    assert notice.startswith("Heavy-work config: INVALID") and "NOT applied" in notice
    assert len(notice) < 320 and "\n" not in notice
    assert "SECRET-TEXT-NOT-A-BOOL" not in notice


@pytest.mark.parametrize("body", [LOCAL_DISABLED, LOCAL_TARGET])
@pytest.mark.parametrize("override", [{}, {"SAFO_HEAVY_MODE": "local"}])
def test_session_start_on_a_local_machine_does_not_prompt_for_a_runner_outage(
    _private_home: Path, tmp_path: Path, body: str, override: dict[str, str]
) -> None:
    put_heavy(_private_home, body)
    script, marker = marker_script(tmp_path, 1)
    path = agents_file(tmp_path / "agents.yaml")
    env = {"SAFO_RUNNER_STATUS": script, **override}
    code, out, _ = hooks("probe", "--agents", str(path), home=_private_home, env=env)
    assert code == 0
    message = str(json.loads(out)["hookSpecificOutput"]["additionalContext"])
    assert "Runner: not probed" in message and "Runner: NOT SEEN" not in message
    assert "Heavy-work config" not in message and not marker.exists()
    assert "safo-suite" in message and "--local" not in message


@pytest.mark.parametrize("body", [None, REMOTE])
def test_session_start_explains_how_to_run_local_suites_with_only_an_env_override(
    _private_home: Path, tmp_path: Path, body: str | None
) -> None:
    if body is not None:
        put_heavy(_private_home, body)
    script, marker = marker_script(tmp_path, 1)
    path = agents_file(tmp_path / "agents.yaml")
    env = {"SAFO_RUNNER_STATUS": script, "SAFO_HEAVY_MODE": "local"}
    code, out, _ = hooks("probe", "--agents", str(path), home=_private_home, env=env)
    assert code == 0
    message = str(json.loads(out)["hookSpecificOutput"]["additionalContext"])
    assert "Runner: not probed" in message and "Runner: NOT SEEN" not in message and not marker.exists()
    assert "SAFO_HEAVY_MODE=local only silences runner probes" in message
    assert "safo-suite --local" in message and "locally with safo-suite." not in message
    assert "heavy_work.enabled: false" in message and "heavy.yaml" in message


def test_session_start_with_an_untrusted_heavy_yaml_fails_closed_and_visibly(
    _private_home: Path, tmp_path: Path
) -> None:
    put_heavy(_private_home, "version: 1\nheavy_work:\n  enabled: false\n  bogus: 1\n")
    script, marker = marker_script(tmp_path, 1)
    path = agents_file(tmp_path / "agents.yaml")
    code, out, _ = hooks("probe", "--agents", str(path), home=_private_home, env={"SAFO_RUNNER_STATUS": script})
    assert code == 0
    message = str(json.loads(out)["hookSpecificOutput"]["additionalContext"])
    assert "Runner: NOT SEEN" in message and marker.exists()
    assert "Heavy-work config: INVALID" in message and "not applied" in message.lower()


def test_hooks_status_reports_the_machine_mode(_private_home: Path, tmp_path: Path) -> None:
    path = agents_file(tmp_path / "agents.yaml")
    put_heavy(_private_home, LOCAL_TARGET)
    code, out, _ = hooks("status", "--agents", str(path), home=_private_home)
    assert code == 0
    assert "heavy-work mode: local [heavy.yaml]" in out and "runner probe: local" in out
    put_heavy(_private_home, BAD_BODIES[3])
    _, out, _ = hooks("status", "--agents", str(path), home=_private_home)
    assert "heavy-work mode: invalid [heavy.yaml] (" in out
