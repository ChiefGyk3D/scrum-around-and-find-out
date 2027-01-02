# SPDX-License-Identifier: Apache-2.0
"""Tests for persistent pool control state and `safo local pool` CLI subcommands (#1206 PR 2)."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from localcli import cli
from safo.errors import ConfigError
from safo.local_pool import LocalPoolScheduler, NodeDrainState
from safo.local_pool_config import NodeAvailability, load_pool_config
from safo.local_pool_state import (
    MAX_STATE_BYTES,
    OWNER_DIR_MODE,
    OWNER_FILE_MODE,
    SCHEMA_VERSION,
    LocalPoolState,
    apply_state_to_scheduler,
    default_pool_state_path,
    load_pool_state,
    mutate_pool_state,
    save_pool_state,
)

GROUP_WRITE_FILE_MODE = stat.S_IRUSR | stat.S_IWUSR | stat.S_IWGRP
GROUP_READ_FILE_MODE = stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP
WORLD_READ_FILE_MODE = stat.S_IRUSR | stat.S_IWUSR | stat.S_IROTH
OWNER_EXEC_FILE_MODE = stat.S_IRWXU
GROUP_READ_DIR_MODE = stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP


def _write_trusted_file(parent: Path, name: str, text: str) -> Path:
    parent.mkdir(mode=OWNER_DIR_MODE, parents=True, exist_ok=True)
    os.chmod(parent, OWNER_DIR_MODE)
    target = parent / name
    target.write_text(text, encoding="utf-8")
    os.chmod(target, OWNER_FILE_MODE)
    return target


def _pool_yaml(*, include_always_on: bool = True) -> str:
    lines = [
        "failure_threshold: 2",
        "cooldown_seconds: 15.0",
        "prefer_warm_model: true",
        "nodes:",
        "  - name: workstation-gpu",
        "    url: http://127.0.0.1:11434",
        "    backend: ollama",
        "    priority: 100",
        "    max_concurrency: 2",
        "    tags: [workstation-gpu, gaming-yield]",
        "    models:",
        "      - name: model-alpha:12b",
        "        num_ctx: 32768",
    ]
    if include_always_on:
        lines.extend(
            [
                "  - name: always-on-box",
                "    url: https://secret-node.example.com:11435",
                "    backend: llama-cpp",
                "    priority: 50",
                "    max_concurrency: 1",
                "    tags: [always-on]",
                "    models:",
                "      - name: model-alpha:12b",
                "        num_ctx: 32768",
            ]
        )
    return "\n".join(lines) + "\n"


# --- State store & scheduler restoration tests -------------------------------


def test_state_default_when_missing_and_atomic_save_0600(tmp_path: Path) -> None:
    state_path = tmp_path / "nested" / "state" / "local-pool-state.json"
    default_state = load_pool_state(state_path)
    assert default_state == LocalPoolState(gaming_mode=False, paused_nodes=(), updated_at="", schema_version=1)
    assert default_pool_state_path(tmp_path) == tmp_path / ".local" / "state" / "safo" / "local-pool-state.json"

    saved = save_pool_state(
        state_path,
        LocalPoolState(
            gaming_mode=True,
            paused_nodes=("node-b", "node-a"),
            updated_at="2027-01-02T14:00:00Z",
            schema_version=SCHEMA_VERSION,
        ),
    )
    assert saved.paused_nodes == ("node-a", "node-b")
    assert stat.S_IMODE(state_path.stat().st_mode) == OWNER_FILE_MODE
    assert stat.S_IMODE(state_path.parent.stat().st_mode) == OWNER_DIR_MODE

    reloaded = load_pool_state(state_path)
    assert reloaded == saved


def test_apply_state_to_scheduler_restores_and_reports_unknown_nodes(tmp_path: Path) -> None:
    cfg = load_pool_config(_write_trusted_file(tmp_path / "cfg", "local-llm.yaml", _pool_yaml()))
    sched = LocalPoolScheduler(cfg)
    state = LocalPoolState(
        gaming_mode=True,
        paused_nodes=("always-on-box", "removed-node"),
        updated_at="2027-01-02T14:00:00Z",
    )
    warnings = apply_state_to_scheduler(sched, state)
    assert warnings == ["ignored unknown paused node 'removed-node' from pool state"]
    snap = sched.queue_status()
    assert snap.gaming_mode is True
    by_name = {n.name: n for n in snap.nodes}
    assert by_name["workstation-gpu"].drain_state == NodeDrainState.PAUSED
    assert by_name["always-on-box"].drain_state == NodeDrainState.PAUSED


# --- Security tests for state file loading & saving --------------------------


def test_state_refuses_symlink_on_load_and_save(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    real = _write_trusted_file(
        state_dir,
        "real.json",
        json.dumps(LocalPoolState(gaming_mode=False, paused_nodes=(), updated_at="2027-01-02T14:00:00Z").to_dict()),
    )
    link = state_dir / "link.json"
    link.symlink_to(real)
    with pytest.raises(ConfigError, match="symbolic link"):
        load_pool_state(link)
    with pytest.raises(ConfigError, match="symbolic link"):
        save_pool_state(link, LocalPoolState(gaming_mode=True, updated_at="2027-01-02T14:00:00Z"))


def test_state_refuses_fifo_on_load_and_save(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    state_dir.mkdir(mode=OWNER_DIR_MODE)
    os.chmod(state_dir, OWNER_DIR_MODE)
    fifo = state_dir / "local-pool-state.json"
    os.mkfifo(fifo, OWNER_FILE_MODE)
    with pytest.raises(ConfigError, match="regular file"):
        load_pool_state(fifo)
    with pytest.raises(ConfigError, match="regular file"):
        save_pool_state(fifo, LocalPoolState(gaming_mode=True, updated_at="2027-01-02T14:00:00Z"))


@pytest.mark.parametrize("bad_mode", [GROUP_WRITE_FILE_MODE, GROUP_READ_FILE_MODE, WORLD_READ_FILE_MODE])
def test_state_refuses_open_permissions(tmp_path: Path, bad_mode: int) -> None:
    state_file = _write_trusted_file(
        tmp_path / "state",
        "local-pool-state.json",
        json.dumps(LocalPoolState(gaming_mode=False, paused_nodes=(), updated_at="2027-01-02T14:00:00Z").to_dict()),
    )
    os.chmod(state_file, bad_mode)
    with pytest.raises(ConfigError, match="group or others"):
        load_pool_state(state_file)
    with pytest.raises(ConfigError, match="group or others"):
        save_pool_state(state_file, LocalPoolState(gaming_mode=True, updated_at="2027-01-02T14:00:00Z"))


@pytest.mark.parametrize(
    "bad_json",
    [
        '{"schema_version": 1, "gaming_mode": false, "gaming_mode": true, "paused_nodes": [], "updated_at": ""}',
        '{"schema_version": 1, "gaming_mode": false, "paused_nodes": []}',
        '{"schema_version": 2, "gaming_mode": false, "paused_nodes": [], "updated_at": ""}',
        '{"schema_version": 1, "gaming_mode": "yes", "paused_nodes": [], "updated_at": ""}',
        '{"schema_version": 1, "gaming_mode": false, "paused_nodes": ["a", "a"], "updated_at": ""}',
        '{"schema_version": 1, "gaming_mode": false, "paused_nodes": [], "updated_at": "", "extra": 1}',
        "{not valid json",
    ],
)
def test_state_refuses_duplicate_key_or_corrupt_json(tmp_path: Path, bad_json: str) -> None:
    state_file = _write_trusted_file(tmp_path / "state", "local-pool-state.json", bad_json)
    with pytest.raises(ConfigError):
        load_pool_state(state_file)


def test_state_refuses_oversized_file(tmp_path: Path) -> None:
    state_file = _write_trusted_file(tmp_path / "state", "local-pool-state.json", " " * (MAX_STATE_BYTES + 1))
    with pytest.raises(ConfigError, match="maximum size"):
        load_pool_state(state_file)


# --- CLI round-trip & output hygiene tests -----------------------------------


def test_cli_gaming_roundtrip_and_zero_urls_in_output(_private_home: Path) -> None:
    cfg = _write_trusted_file(_private_home / "cfg", "local-llm.yaml", _pool_yaml())
    state = _private_home / "state" / "local-pool-state.json"

    # Initial status (default state, no state file yet)
    code, out, err = cli(
        "local", "pool", "status", "--config", str(cfg), "--state", str(state), "--json", home=_private_home
    )
    assert code == 0, (out, err)
    assert "http://" not in out and "https://" not in out and "127.0.0.1" not in out and "secret-node" not in out
    data = json.loads(out)
    assert data["action"] == "status"
    assert data["availability"] == NodeAvailability.READY.value
    assert data["active"] == 0
    assert data["queued"] == 0
    assert data["gaming_mode"] is False
    assert data["live_health_probed"] is False
    assert data["unload_dispatched"] is False
    assert data["warnings"] == []
    assert [n["name"] for n in data["nodes"]] == ["workstation-gpu", "always-on-box"]
    assert data["nodes"][0]["unload_capable"] is True
    assert data["nodes"][1]["unload_capable"] is False

    # gaming on -> yields workstation-gpu, keeps always-on-box ready
    code, out, err = cli(
        "local", "pool", "gaming", "on", "--config", str(cfg), "--state", str(state), "--json", home=_private_home
    )
    assert code == 0, (out, err)
    assert "http://" not in out and "https://" not in out and "127.0.0.1" not in out
    g_on = json.loads(out)
    assert g_on["gaming_mode"] is True
    assert g_on["yielded_nodes"] == ["workstation-gpu"]
    assert g_on["always_on_ready_nodes"] == ["always-on-box"]
    assert len(g_on["unload_actions"]) == 1
    assert g_on["unload_actions"][0] == {"node": "workstation-gpu", "backend": "ollama", "model": "model-alpha:12b"}
    assert g_on["warnings"] == []
    assert stat.S_IMODE(state.stat().st_mode) == OWNER_FILE_MODE

    # status reflects gaming_mode=True and workstation-gpu paused
    code, out, err = cli("local", "pool", "status", "--config", str(cfg), "--state", str(state), home=_private_home)
    assert code == 0, (out, err)
    assert "gaming_mode=on" in out
    assert "workstation-gpu" in out and "disabled/paused" in out
    assert "always-on-box" in out and "ready/active" in out
    assert "http://" not in out and "https://" not in out and "127.0.0.1" not in out and "secret-node" not in out

    # gaming off -> restores workstation-gpu
    code, out, err = cli(
        "local", "pool", "gaming", "off", "--config", str(cfg), "--state", str(state), "--json", home=_private_home
    )
    assert code == 0, (out, err)
    g_off = json.loads(out)
    assert g_off["gaming_mode"] is False
    assert g_off["resumed_yield_nodes"] == ["workstation-gpu"]
    assert g_off["unload_actions"] == []

    code, out, err = cli(
        "local", "pool", "status", "--config", str(cfg), "--state", str(state), "--json", home=_private_home
    )
    assert code == 0, (out, err)
    after = json.loads(out)
    assert after["gaming_mode"] is False
    assert all(n["availability"] == "ready" for n in after["nodes"])


def test_cli_pause_resume_roundtrip_and_unknown_node_refusal(_private_home: Path) -> None:
    cfg = _write_trusted_file(_private_home / "cfg", "local-llm.yaml", _pool_yaml())
    state = _private_home / "state" / "local-pool-state.json"

    # Pause known node
    code, out, err = cli(
        "local",
        "pool",
        "pause",
        "workstation-gpu",
        "--config",
        str(cfg),
        "--state",
        str(state),
        "--json",
        home=_private_home,
    )
    assert code == 0, (out, err)
    paused = json.loads(out)
    assert paused["action"] == "pause"
    assert paused["node"] == "workstation-gpu"
    assert paused["drain_state"] == "paused"
    assert paused["paused_nodes"] == ["workstation-gpu"]
    assert paused["live_health_probed"] is False
    assert paused["unload_dispatched"] is False
    assert len(paused["unload_actions"]) == 1
    assert stat.S_IMODE(state.stat().st_mode) == OWNER_FILE_MODE

    before_bytes = state.read_bytes()

    # Unknown node refusal on pause and resume leaves state completely unchanged
    code, _, err = cli(
        "local", "pool", "pause", "no-such-node", "--config", str(cfg), "--state", str(state), home=_private_home
    )
    assert code != 0
    assert "unknown pool node" in err
    assert state.read_bytes() == before_bytes

    code, _, err = cli(
        "local", "pool", "resume", "no-such-node", "--config", str(cfg), "--state", str(state), home=_private_home
    )
    assert code != 0
    assert "unknown pool node" in err
    assert state.read_bytes() == before_bytes

    # Resume known node
    code, out, err = cli(
        "local",
        "pool",
        "resume",
        "workstation-gpu",
        "--config",
        str(cfg),
        "--state",
        str(state),
        "--json",
        home=_private_home,
    )
    assert code == 0, (out, err)
    resumed = json.loads(out)
    assert resumed["action"] == "resume"
    assert resumed["drain_state"] == "active"
    assert resumed["paused_nodes"] == []
    assert resumed["live_health_probed"] is False
    assert resumed["unload_dispatched"] is False
    assert "unload_actions" not in resumed


def test_cli_gaming_on_warns_fail_closed_when_zero_always_on_nodes_remain(_private_home: Path) -> None:
    cfg = _write_trusted_file(_private_home / "cfg", "local-llm.yaml", _pool_yaml(include_always_on=False))
    state = _private_home / "state" / "local-pool-state.json"

    code, out, err = cli(
        "local", "pool", "gaming", "on", "--config", str(cfg), "--state", str(state), "--json", home=_private_home
    )
    assert code == 0, (out, err)
    payload = json.loads(out)
    assert payload["gaming_mode"] is True
    assert payload["always_on_ready_nodes"] == []
    assert any("zero healthy always-on nodes" in w and "fail closed" in w for w in payload["warnings"])

    # Text status also shows the fail-closed warning
    code, out, err = cli("local", "pool", "status", "--config", str(cfg), "--state", str(state), home=_private_home)
    assert code == 0, (out, err)
    assert "warning:" in out
    assert "zero healthy always-on nodes" in out
    assert "fail closed" in out


def test_cli_rejects_bad_pool_subcommands_and_unrelated_flags(_private_home: Path) -> None:
    cfg = _write_trusted_file(_private_home / "cfg", "local-llm.yaml", _pool_yaml())
    state = _private_home / "state" / "local-pool-state.json"

    for bad_argv in (
        ("local", "pool", "--config", str(cfg), "--state", str(state)),
        ("local", "pool", "bogus", "--config", str(cfg), "--state", str(state)),
        ("local", "pool", "gaming", "maybe", "--config", str(cfg), "--state", str(state)),
        ("local", "pool", "pause", "--config", str(cfg), "--state", str(state)),
        ("local", "pool", "status", "extra", "--config", str(cfg), "--state", str(state)),
        ("local", "pool", "status", "--config", str(cfg), "--days", "7"),
        ("local", "report", "--config", str(cfg)),
    ):
        code, _, _ = cli(*bad_argv, home=_private_home)
        assert code == 2, bad_argv


def test_state_enforces_exact_0600_file_and_0700_dir_modes(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    state_file = _write_trusted_file(
        state_dir,
        "local-pool-state.json",
        json.dumps(LocalPoolState(gaming_mode=False, paused_nodes=(), updated_at="2027-01-02T14:00:00Z").to_dict()),
    )
    os.chmod(state_file, OWNER_EXEC_FILE_MODE)
    with pytest.raises(ConfigError, match="exact 0600"):
        load_pool_state(state_file)
    os.chmod(state_file, OWNER_FILE_MODE)

    os.chmod(state_dir, GROUP_READ_DIR_MODE)
    with pytest.raises(ConfigError, match="exact 0700"):
        load_pool_state(state_file)
    with pytest.raises(ConfigError, match="exact 0700"):
        save_pool_state(state_file, LocalPoolState(gaming_mode=True, updated_at="2027-01-02T14:00:00Z"))


def test_concurrent_mutations_preserve_both_updates_via_flock(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor

    state_path = tmp_path / "state" / "local-pool-state.json"

    def _pause_node(name: str) -> None:
        mutate_pool_state(
            state_path,
            lambda cur: LocalPoolState(
                gaming_mode=cur.gaming_mode,
                paused_nodes=tuple(sorted({*cur.paused_nodes, name})),
                updated_at="2027-01-02T14:00:00Z",
            ),
        )

    def _enable_gaming() -> None:
        mutate_pool_state(
            state_path,
            lambda cur: LocalPoolState(
                gaming_mode=True,
                paused_nodes=cur.paused_nodes,
                updated_at="2027-01-02T14:00:00Z",
            ),
        )

    with ThreadPoolExecutor(max_workers=4) as pool:
        futs = [
            pool.submit(_pause_node, "node-a"),
            pool.submit(_pause_node, "node-b"),
            pool.submit(_enable_gaming),
            pool.submit(_pause_node, "node-c"),
        ]
        for fut in futs:
            fut.result()

    final = load_pool_state(state_path)
    assert final.gaming_mode is True
    assert final.paused_nodes == ("node-a", "node-b", "node-c")


def test_cli_redacts_url_shaped_model_and_marks_offline_projection(_private_home: Path) -> None:
    url_model_yaml = (
        "nodes:\n"
        "  - name: ws\n"
        "    url: http://127.0.0.1:11434\n"
        "    backend: ollama\n"
        "    tags: [gaming-yield]\n"
        "    models:\n"
        "      - name: http://leak.example/model\n"
        "        num_ctx: 8192\n"
    )
    cfg = _write_trusted_file(_private_home / "cfg", "local-llm.yaml", url_model_yaml)
    state = _private_home / "state" / "local-pool-state.json"
    code, out, err = cli(
        "local", "pool", "gaming", "on", "--config", str(cfg), "--state", str(state), "--json", home=_private_home
    )
    assert code == 0, (out, err)
    assert "http://" not in out and "leak.example" not in out
    payload = json.loads(out)
    assert payload["unload_dispatched"] is False
    assert payload["live_health_probed"] is False
    assert payload["unload_actions"][0]["model"] == "<redacted-url>"
