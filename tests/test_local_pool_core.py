# SPDX-License-Identifier: Apache-2.0
"""Tests for the multi-node local LLM pool config loader and scheduler (#1206 PR 1)."""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path

import pytest

from safo.errors import ConfigError
from safo.local_pool import (
    EXIT_BUSY,
    BusySkipDecision,
    CircuitState,
    DataClass,
    DispatchLease,
    JobPriority,
    LocalPoolScheduler,
    NodeDrainState,
    PoolJob,
    PoolUnavailableError,
    UnloadAction,
)
from safo.local_pool_config import (
    MAX_CONFIG_BYTES,
    LocalNodeConfig,
    LocalPoolConfig,
    ModelSpec,
    NodeAvailability,
    default_pool_config_path,
    load_pool_config,
    validate_node_url,
)

OWNER_DIR_MODE = stat.S_IRWXU
OWNER_FILE_MODE = stat.S_IRUSR | stat.S_IWUSR
GROUP_WRITE_FILE_MODE = stat.S_IRUSR | stat.S_IWUSR | stat.S_IWGRP


class _FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _write_trusted_yaml(tmp_path: Path, text: str, name: str = "local-llm.yaml") -> Path:
    cfg_dir = tmp_path / "cfg"
    cfg_dir.mkdir(mode=OWNER_DIR_MODE, exist_ok=True)
    os.chmod(cfg_dir, OWNER_DIR_MODE)
    cfg = cfg_dir / name
    cfg.write_text(text, encoding="utf-8")
    os.chmod(cfg, OWNER_FILE_MODE)
    return cfg


def _sample_yaml() -> str:
    return (
        "failure_threshold: 2\n"
        "cooldown_seconds: 15.0\n"
        "prefer_warm_model: true\n"
        "nodes:\n"
        "  - name: workstation-gpu\n"
        "    url: http://127.0.0.1:11434/\n"
        "    backend: ollama\n"
        "    priority: 100\n"
        "    max_concurrency: 2\n"
        "    tags: [workstation-gpu, gaming-yield]\n"
        "    models:\n"
        "      - name: model-alpha:12b\n"
        "        num_ctx: 32768\n"
        "  - name: always-on-box\n"
        "    url: https://node-b.example.com:11434\n"
        "    backend: llama-swap\n"
        "    priority: 50\n"
        "    max_concurrency: 1\n"
        "    tags: [always-on]\n"
        "    models:\n"
        "      - name: model-alpha:12b\n"
        "        num_ctx: 32768\n"
    )


def _two_node_config(*, failure_threshold: int = 2, cooldown_seconds: float = 15.0) -> LocalPoolConfig:
    model = ModelSpec(name="model-alpha:12b", num_ctx=32768)
    node_workstation = LocalNodeConfig(
        name="workstation-gpu",
        url="http://127.0.0.1:11434",
        backend="ollama",
        models=(model,),
        priority=100,
        max_concurrency=1,
        tags=frozenset({"workstation-gpu", "gaming-yield"}),
    )
    node_always_on = LocalNodeConfig(
        name="always-on-box",
        url="http://127.0.0.1:11435",
        backend="ollama",
        models=(model,),
        priority=50,
        max_concurrency=1,
        tags=frozenset({"always-on"}),
    )
    return LocalPoolConfig(
        nodes=(node_workstation, node_always_on),
        failure_threshold=failure_threshold,
        cooldown_seconds=cooldown_seconds,
        prefer_warm_model=True,
    )


# --- Config trust & validation tests -----------------------------------------


def test_load_valid_pool_config(tmp_path: Path) -> None:
    cfg_path = _write_trusted_yaml(tmp_path, _sample_yaml())
    cfg = load_pool_config(cfg_path)
    assert cfg.is_configured is True
    assert cfg.failure_threshold == 2
    assert cfg.cooldown_seconds == 15.0
    assert cfg.prefer_warm_model is True
    assert len(cfg.nodes) == 2
    assert cfg.nodes[0].name == "workstation-gpu"
    assert cfg.nodes[0].url == "http://127.0.0.1:11434"
    assert cfg.nodes[0].backend == "ollama"
    assert cfg.nodes[0].supports("model-alpha:12b", 32768)
    assert not cfg.nodes[0].supports("model-alpha:12b", 8192)
    assert default_pool_config_path(tmp_path) == tmp_path / ".config" / "safo" / "local-llm.yaml"


def test_config_refuses_symlink(tmp_path: Path) -> None:
    real = _write_trusted_yaml(tmp_path, _sample_yaml(), name="real.yaml")
    link = real.parent / "link.yaml"
    link.symlink_to(real)
    with pytest.raises(ConfigError, match="symbolic link"):
        load_pool_config(link)


def test_config_refuses_fifo(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "cfg"
    cfg_dir.mkdir(mode=OWNER_DIR_MODE)
    os.chmod(cfg_dir, OWNER_DIR_MODE)
    fifo = cfg_dir / "local-llm.yaml"
    os.mkfifo(fifo, OWNER_FILE_MODE)
    with pytest.raises(ConfigError, match="regular file"):
        load_pool_config(fifo)


def test_config_refuses_group_writable_file(tmp_path: Path) -> None:
    cfg_path = _write_trusted_yaml(tmp_path, _sample_yaml())
    os.chmod(cfg_path, GROUP_WRITE_FILE_MODE)
    with pytest.raises(ConfigError, match="writable"):
        load_pool_config(cfg_path)


def test_config_refuses_oversized_file(tmp_path: Path) -> None:
    cfg_path = _write_trusted_yaml(tmp_path, "a" * (MAX_CONFIG_BYTES + 1))
    with pytest.raises(ConfigError, match="larger than"):
        load_pool_config(cfg_path)


def test_config_refuses_duplicate_yaml_keys(tmp_path: Path) -> None:
    dup_yaml = (
        "nodes:\n"
        "  - name: node-a\n"
        "    name: node-b\n"
        "    url: http://127.0.0.1:11434\n"
        "    backend: ollama\n"
        "    models:\n"
        "      - name: m1\n"
        "        num_ctx: 8192\n"
    )
    cfg_path = _write_trusted_yaml(tmp_path, dup_yaml)
    with pytest.raises(ConfigError, match="duplicate key"):
        load_pool_config(cfg_path)


def test_config_refuses_aliases_and_anchors(tmp_path: Path) -> None:
    anchor_yaml = (
        "nodes:\n"
        "  - &n1\n"
        "    name: node-a\n"
        "    url: http://127.0.0.1:11434\n"
        "    backend: ollama\n"
        "    models:\n"
        "      - name: m1\n"
        "        num_ctx: 8192\n"
        "  - *n1\n"
    )
    cfg_path = _write_trusted_yaml(tmp_path, anchor_yaml)
    with pytest.raises(ConfigError, match="anchors are not allowed"):
        load_pool_config(cfg_path)


def test_config_refuses_unknown_keys(tmp_path: Path) -> None:
    bad_yaml = "extra_flag: true\nnodes: []\n"
    cfg_path = _write_trusted_yaml(tmp_path, bad_yaml)
    with pytest.raises(ConfigError, match="unknown top-level key"):
        load_pool_config(cfg_path)


@pytest.mark.parametrize(
    "bad_url,expected",
    [
        ("ftp://127.0.0.1:11434", "http or https"),
        ("file:///etc/passwd", "http or https"),
        ("http://" + "user" + ":" + "pass" + "@127.0.0.1:11434", "credentials"),
        ("http://127.0.0.1:11434\nX-Injected: 1", "whitespace or control"),
        ("http://127.0.0.1:11434?x=1", "query and fragment"),
        ("http://127.0.0.1:11434?", "query and fragment"),
        ("http://127.0.0.1:11434#", "query and fragment"),
        ("http://:11434", "host"),
        ("http://[::1", "malformed URL"),
    ],
)
def test_validate_node_url_rejects_unsafe_inputs(bad_url: str, expected: str) -> None:
    with pytest.raises(ConfigError, match=expected):
        validate_node_url(bad_url)


def test_no_hardcoded_hostnames_or_lan_ips_in_pool_modules() -> None:
    root = Path(__file__).parent.parent / "src" / "safo"
    lan_ip_re = re.compile(
        r"\b(?:10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|100\.\d+\.\d+\.\d+)\b"
    )
    for mod in ("local_pool_config.py", "local_pool.py"):
        text = (root / mod).read_text(encoding="utf-8")
        assert not lan_ip_re.search(text), f"hardcoded LAN IP found in {mod}"
        assert "11434" not in text, f"hardcoded port found in {mod}"


# --- Priority FIFO scheduling tests ------------------------------------------


def test_priority_fifo_preempts_optional_draft_and_preserves_fifo() -> None:
    cfg = LocalPoolConfig(
        nodes=(
            LocalNodeConfig(
                name="single-node",
                url="http://127.0.0.1:11434",
                backend="ollama",
                models=(ModelSpec("m1", 8192),),
                priority=10,
                max_concurrency=1,
            ),
        )
    )
    sched = LocalPoolScheduler(cfg)
    sched.enqueue(PoolJob("opt-1", "m1", 8192, DataClass.PUBLIC, JobPriority.OPTIONAL_DRAFT))
    sched.enqueue(PoolJob("bulk-1", "m1", 8192, DataClass.PUBLIC, JobPriority.BULK_DIGEST))
    sched.enqueue(PoolJob("priv-1", "m1", 8192, DataClass.PRIVATE, JobPriority.PRIVACY_REQUIRED))
    sched.enqueue(PoolJob("priv-2", "m1", 8192, DataClass.SENSITIVE, JobPriority.OPTIONAL_DRAFT))
    sched.enqueue(PoolJob("bulk-2", "m1", 8192, DataClass.INTERNAL, JobPriority.BULK_DIGEST))

    order: list[str] = []
    while True:
        res = sched.dispatch_next()
        if res is None:
            break
        assert isinstance(res, DispatchLease)
        order.append(res.job_id)
        sched.complete_job(res.job_id, success=True)

    assert order == ["priv-1", "priv-2", "bulk-1", "bulk-2", "opt-1"]


# --- Warm-model affinity tests -----------------------------------------------


def test_warm_model_affinity_prefers_warm_node_over_higher_priority_cold_node() -> None:
    cfg = _two_node_config()
    sched = LocalPoolScheduler(cfg)
    # always-on-box has lower priority (50 vs 100) but already has the model warm in VRAM
    sched.report_warm_models("always-on-box", [("model-alpha:12b", 32768)])
    sched.enqueue(PoolJob("j1", "model-alpha:12b", 32768, DataClass.PUBLIC, JobPriority.BULK_DIGEST))
    lease = sched.dispatch_next()
    assert isinstance(lease, DispatchLease)
    assert lease.node_name == "always-on-box"
    assert lease.warm_hit is True


def test_cold_nodes_break_ties_by_priority_then_lowest_load() -> None:
    model = ModelSpec("m1", 8192)
    cfg = LocalPoolConfig(
        nodes=(
            LocalNodeConfig("node-a", "http://127.0.0.1:11434", "ollama", (model,), priority=50, max_concurrency=2),
            LocalNodeConfig("node-b", "http://127.0.0.1:11435", "ollama", (model,), priority=50, max_concurrency=2),
        ),
        prefer_warm_model=False,
    )
    sched = LocalPoolScheduler(cfg)
    sched.enqueue(PoolJob("j1", "m1", 8192, DataClass.PUBLIC, JobPriority.BULK_DIGEST))
    sched.enqueue(PoolJob("j2", "m1", 8192, DataClass.PUBLIC, JobPriority.BULK_DIGEST))

    l1 = sched.dispatch_next()
    l2 = sched.dispatch_next()
    assert isinstance(l1, DispatchLease)
    assert isinstance(l2, DispatchLease)
    assert l1.node_name == "node-a"
    assert l2.node_name == "node-b"


# --- Circuit breaker failover & half-open recovery tests ---------------------


def test_circuit_breaker_opens_fails_over_and_recovers_after_cooldown() -> None:
    clock = _FakeClock(start=100.0)
    cfg = _two_node_config(failure_threshold=2, cooldown_seconds=20.0)
    sched = LocalPoolScheduler(cfg, clock=clock)

    # First two failures on workstation-gpu (priority 100) open its breaker
    for idx in (1, 2):
        sched.enqueue(PoolJob(f"fail-{idx}", "model-alpha:12b", 32768, DataClass.PUBLIC, JobPriority.BULK_DIGEST))
        lease = sched.dispatch_next()
        assert isinstance(lease, DispatchLease)
        assert lease.node_name == "workstation-gpu"
        sched.complete_job(lease.job_id, success=False)

    status = sched.queue_status()
    ws = next(n for n in status.nodes if n.name == "workstation-gpu")
    assert ws.circuit_state == CircuitState.OPEN
    assert ws.availability == NodeAvailability.UNAVAILABLE

    # Next job fails over automatically to always-on-box
    sched.enqueue(PoolJob("ok-1", "model-alpha:12b", 32768, DataClass.PUBLIC, JobPriority.BULK_DIGEST))
    failover = sched.dispatch_next()
    assert isinstance(failover, DispatchLease)
    assert failover.node_name == "always-on-box"
    sched.complete_job(failover.job_id, success=True)

    # Advance past cooldown; workstation-gpu becomes HALF_OPEN and accepts a single probe
    clock.advance(25.0)
    sched.report_warm_models("always-on-box", [])
    sched.enqueue(PoolJob("probe-1", "model-alpha:12b", 32768, DataClass.PUBLIC, JobPriority.BULK_DIGEST))
    probe = sched.dispatch_next()
    assert isinstance(probe, DispatchLease)
    assert probe.node_name == "workstation-gpu"
    sched.complete_job(probe.job_id, success=True)

    recovered = next(n for n in sched.queue_status().nodes if n.name == "workstation-gpu")
    assert recovered.circuit_state == CircuitState.CLOSED
    assert recovered.consecutive_failures == 0
    assert recovered.availability == NodeAvailability.READY


# --- Gaming mode drain & keep_alive: 0 unload tests --------------------------


def test_gaming_mode_drains_inflight_unloads_once_drained_and_routes_to_always_on() -> None:
    unloads: list[UnloadAction] = []
    cfg = _two_node_config()
    sched = LocalPoolScheduler(cfg, unload_callback=unloads.append)

    # Start an in-flight job on workstation-gpu (tagged gaming-yield)
    sched.enqueue(PoolJob("inflight-1", "model-alpha:12b", 32768, DataClass.PRIVATE, JobPriority.PRIVACY_REQUIRED))
    lease1 = sched.dispatch_next()
    assert isinstance(lease1, DispatchLease)
    assert lease1.node_name == "workstation-gpu"

    # Toggle gaming on while job is active: must mark draining and NOT unload yet
    immediate_unloads = sched.set_gaming_mode(True)
    assert immediate_unloads == []
    assert unloads == []

    snap = sched.queue_status()
    assert snap.gaming_mode is True
    ws = next(n for n in snap.nodes if n.name == "workstation-gpu")
    assert ws.drain_state == NodeDrainState.DRAINING
    assert ws.availability == NodeAvailability.BUSY

    # Concurrent new job routes seamlessly to always-on-box (zero dropped jobs)
    sched.enqueue(PoolJob("concurrent-2", "model-alpha:12b", 32768, DataClass.PRIVATE, JobPriority.PRIVACY_REQUIRED))
    lease2 = sched.dispatch_next()
    assert isinstance(lease2, DispatchLease)
    assert lease2.node_name == "always-on-box"

    # Completing the in-flight job on workstation-gpu triggers keep_alive: 0 unload
    drain_unloads = sched.complete_job("inflight-1", success=True)
    assert len(drain_unloads) == 1
    assert drain_unloads[0].node_name == "workstation-gpu"
    assert drain_unloads[0].payload == {"model": "model-alpha:12b", "keep_alive": 0}
    assert unloads == drain_unloads

    ws_after = next(n for n in sched.queue_status().nodes if n.name == "workstation-gpu")
    assert ws_after.drain_state == NodeDrainState.PAUSED
    assert ws_after.availability == NodeAvailability.DISABLED
    assert ws_after.warm_models == ()

    # Gaming off re-admits workstation-gpu immediately
    sched.complete_job("concurrent-2", success=True)
    sched.report_warm_models("always-on-box", [])
    sched.set_gaming_mode(False)
    sched.enqueue(PoolJob("after-gaming", "model-alpha:12b", 32768, DataClass.PUBLIC, JobPriority.BULK_DIGEST))
    lease3 = sched.dispatch_next()
    assert isinstance(lease3, DispatchLease)
    assert lease3.node_name == "workstation-gpu"


# --- Fail-closed privacy & audited busy-skip tests ---------------------------


def test_private_and_sensitive_fail_closed_when_all_nodes_paused() -> None:
    cfg = _two_node_config()
    sched = LocalPoolScheduler(cfg)
    sched.pause_node("workstation-gpu")
    sched.pause_node("always-on-box")

    for data_class in (DataClass.PRIVATE, DataClass.SENSITIVE):
        sched.enqueue(
            PoolJob(f"job-{data_class.value}", "model-alpha:12b", 32768, data_class, JobPriority.OPTIONAL_DRAFT)
        )
        with pytest.raises(PoolUnavailableError, match="no cloud fallback"):
            sched.dispatch_next()

    # Private/sensitive jobs remain queued (not dropped) and dispatch once a node recovers
    assert sched.queue_status().queued == 2
    sched.resume_node("always-on-box")
    lease1 = sched.dispatch_next()
    assert isinstance(lease1, DispatchLease)
    assert lease1.job_id == "job-private"
    sched.complete_job(lease1.job_id, success=True)
    lease2 = sched.dispatch_next()
    assert isinstance(lease2, DispatchLease)
    assert lease2.job_id == "job-sensitive"


def test_inflight_success_does_not_close_open_circuit() -> None:
    clock = _FakeClock(start=100.0)
    model = ModelSpec("m1", 8192)
    cfg = LocalPoolConfig(
        nodes=(
            LocalNodeConfig("node-a", "http://127.0.0.1:11434", "ollama", (model,), priority=10, max_concurrency=3),
        ),
        failure_threshold=2,
        cooldown_seconds=30.0,
    )
    sched = LocalPoolScheduler(cfg, clock=clock)
    for jid in ("slow-ok", "fail-1", "fail-2"):
        sched.enqueue(PoolJob(jid, "m1", 8192, DataClass.PUBLIC, JobPriority.BULK_DIGEST))
        assert isinstance(sched.dispatch_next(), DispatchLease)

    # Two failures open the circuit while slow-ok is still in flight
    sched.complete_job("fail-1", success=False)
    sched.complete_job("fail-2", success=False)
    assert sched.queue_status().nodes[0].circuit_state == CircuitState.OPEN

    # Completing slow-ok successfully must NOT close the OPEN circuit or bypass cooldown
    sched.complete_job("slow-ok", success=True)
    assert sched.queue_status().nodes[0].circuit_state == CircuitState.OPEN
    assert sched.queue_status().nodes[0].availability == NodeAvailability.UNAVAILABLE


def test_unload_failure_retains_warm_state_for_retry() -> None:
    attempts = 0

    def flaky_unload(_action: UnloadAction) -> None:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise RuntimeError("transient unload failure")

    cfg = _two_node_config()
    sched = LocalPoolScheduler(cfg, unload_callback=flaky_unload)
    sched.report_warm_models("workstation-gpu", [("model-alpha:12b", 32768)])

    with pytest.raises(RuntimeError, match="transient unload failure"):
        sched.set_gaming_mode(True)

    # Warm model is retained after callback failure and cleared on retry
    ws = next(n for n in sched.queue_status().nodes if n.name == "workstation-gpu")
    assert ws.warm_models == (("model-alpha:12b", 32768),)

    retry_unloads = sched.set_gaming_mode(True)
    assert len(retry_unloads) == 1
    ws_after = next(n for n in sched.queue_status().nodes if n.name == "workstation-gpu")
    assert ws_after.warm_models == ()


def test_saturated_head_job_does_not_block_runnable_job_on_other_node() -> None:
    cfg = LocalPoolConfig(
        nodes=(
            LocalNodeConfig(
                "node-a", "http://127.0.0.1:11434", "ollama", (ModelSpec("model-a", 8192),), max_concurrency=1
            ),
            LocalNodeConfig(
                "node-b", "http://127.0.0.1:11435", "ollama", (ModelSpec("model-b", 8192),), max_concurrency=1
            ),
        )
    )
    sched = LocalPoolScheduler(cfg)
    sched.enqueue(PoolJob("a-1", "model-a", 8192, DataClass.PRIVATE, JobPriority.PRIVACY_REQUIRED))
    assert isinstance(sched.dispatch_next(), DispatchLease)

    # a-2 is higher priority but node-a is saturated; b-1 on free node-b must still dispatch
    sched.enqueue(PoolJob("a-2", "model-a", 8192, DataClass.PRIVATE, JobPriority.PRIVACY_REQUIRED))
    sched.enqueue(PoolJob("b-1", "model-b", 8192, DataClass.PUBLIC, JobPriority.BULK_DIGEST))
    lease_b = sched.dispatch_next()
    assert isinstance(lease_b, DispatchLease)
    assert lease_b.job_id == "b-1"
    assert lease_b.node_name == "node-b"
    assert sched.queue_status().queued == 1


def test_concurrent_dispatch_respects_max_concurrency() -> None:
    from concurrent.futures import ThreadPoolExecutor

    cfg = LocalPoolConfig(
        nodes=(
            LocalNodeConfig("node-a", "http://127.0.0.1:11434", "ollama", (ModelSpec("m1", 8192),), max_concurrency=2),
        )
    )
    sched = LocalPoolScheduler(cfg)
    for i in range(10):
        sched.enqueue(PoolJob(f"j-{i}", "m1", 8192, DataClass.PRIVATE, JobPriority.PRIVACY_REQUIRED))

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(lambda _: sched.dispatch_next(), range(10)))

    leases = [r for r in results if isinstance(r, DispatchLease)]
    assert len(leases) == 2
    assert sched.queue_status().active == 2
    assert sched.queue_status().queued == 8


def test_stale_inflight_success_does_not_close_half_open_circuit() -> None:
    clock = _FakeClock(start=100.0)
    model = ModelSpec("m1", 8192)
    cfg = LocalPoolConfig(
        nodes=(
            LocalNodeConfig("node-a", "http://127.0.0.1:11434", "ollama", (model,), priority=10, max_concurrency=3),
        ),
        failure_threshold=2,
        cooldown_seconds=20.0,
    )
    sched = LocalPoolScheduler(cfg, clock=clock)
    for jid in ("stale-ok", "fail-1", "fail-2"):
        sched.enqueue(PoolJob(jid, "m1", 8192, DataClass.PUBLIC, JobPriority.BULK_DIGEST))
        assert isinstance(sched.dispatch_next(), DispatchLease)

    sched.complete_job("fail-1", success=False)
    sched.complete_job("fail-2", success=False)
    clock.advance(25.0)
    # Trigger transition to HALF_OPEN via status check / probe dispatch
    sched.enqueue(PoolJob("probe-1", "m1", 8192, DataClass.PUBLIC, JobPriority.BULK_DIGEST))
    probe = sched.dispatch_next()
    assert isinstance(probe, DispatchLease)
    assert probe.job_id == "probe-1"

    # Stale job completing (success or failure) must NOT disturb HALF_OPEN; only probe-1 can close it
    sched.complete_job("stale-ok", success=False)
    assert sched.queue_status().nodes[0].circuit_state == CircuitState.HALF_OPEN

    sched.complete_job("probe-1", success=True)
    assert sched.queue_status().nodes[0].circuit_state == CircuitState.CLOSED


def test_unavailable_head_job_does_not_block_healthy_node_job() -> None:
    cfg = LocalPoolConfig(
        nodes=(
            LocalNodeConfig(
                "node-a", "http://127.0.0.1:11434", "ollama", (ModelSpec("model-a", 8192),), max_concurrency=1
            ),
            LocalNodeConfig(
                "node-b", "http://127.0.0.1:11435", "ollama", (ModelSpec("model-b", 8192),), max_concurrency=1
            ),
        )
    )
    sched = LocalPoolScheduler(cfg)
    sched.pause_node("node-a")
    sched.enqueue(PoolJob("a-unavail", "model-a", 8192, DataClass.PRIVATE, JobPriority.PRIVACY_REQUIRED))
    sched.enqueue(PoolJob("b-ready", "model-b", 8192, DataClass.PUBLIC, JobPriority.BULK_DIGEST))

    lease = sched.dispatch_next()
    assert isinstance(lease, DispatchLease)
    assert lease.job_id == "b-ready"
    assert sched.queue_status().queued == 1
    with pytest.raises(PoolUnavailableError, match="no cloud fallback"):
        sched.dispatch_next()


def test_no_unload_callback_does_not_falsely_clear_warm_models() -> None:
    cfg = _two_node_config()
    sched = LocalPoolScheduler(cfg, unload_callback=None)
    sched.report_warm_models("workstation-gpu", [("model-alpha:12b", 32768)])
    planned = sched.set_gaming_mode(True)
    assert len(planned) == 1
    assert planned[0].payload == {"model": "model-alpha:12b", "keep_alive": 0}
    ws = next(n for n in sched.queue_status().nodes if n.name == "workstation-gpu")
    assert ws.warm_models == (("model-alpha:12b", 32768),)


def test_node_stays_unavailable_while_unload_callback_runs() -> None:
    import threading

    cfg = LocalPoolConfig(
        nodes=(
            LocalNodeConfig(
                "ws",
                "http://127.0.0.1:11434",
                "ollama",
                (ModelSpec("m1", 8192),),
                max_concurrency=1,
                tags=frozenset({"gaming-yield"}),
            ),
        )
    )
    entered = threading.Event()
    release = threading.Event()

    def slow_unload(_action: UnloadAction) -> None:
        entered.set()
        release.wait(timeout=5.0)

    sched = LocalPoolScheduler(cfg, unload_callback=slow_unload)
    sched.report_warm_models("ws", [("m1", 8192)])

    t = threading.Thread(target=sched.set_gaming_mode, args=(True,))
    t.start()
    assert entered.wait(timeout=5.0)

    # Second concurrent gaming/pause call must not start a duplicate unload or clear unloading
    assert sched.set_gaming_mode(True) == []
    # Even if gaming mode is turned off mid-unload, ws must NOT admit until unload finishes
    sched.set_gaming_mode(False)
    sched.enqueue(PoolJob("j-mid-unload", "m1", 8192, DataClass.PRIVATE, JobPriority.PRIVACY_REQUIRED))
    with pytest.raises(PoolUnavailableError):
        sched.dispatch_next()

    release.set()
    t.join(timeout=5.0)
    lease = sched.dispatch_next()
    assert isinstance(lease, DispatchLease)
    assert lease.job_id == "j-mid-unload"


def test_pool_job_rejects_float_num_ctx_and_non_string_unknown_keys() -> None:
    from safo.local_pool_config import parse_pool_config

    with pytest.raises(ValueError, match="positive integer"):
        PoolJob("j-float", "m1", 8192.0, DataClass.PUBLIC, JobPriority.BULK_DIGEST)  # type: ignore[arg-type]  # testing runtime float rejection

    with pytest.raises(ConfigError, match="unknown top-level key"):
        parse_pool_config({1: "bad", "nodes": []})


def test_hyphenated_backends_and_gaming_yield_unload_capability(tmp_path: Path) -> None:
    good_yaml = (
        "nodes:\n"
        "  - name: cpp-node\n"
        "    url: http://127.0.0.1:11434\n"
        "    backend: llama-cpp\n"
        "    tags: [always-on]\n"
        "    models:\n"
        "      - name: m1\n"
        "        num_ctx: 8192\n"
        "  - name: swap-node\n"
        "    url: http://127.0.0.1:11435\n"
        "    backend: llama-swap\n"
        "    tags: [gaming-yield]\n"
        "    models:\n"
        "      - name: org/model:q4\n"
        "        num_ctx: 8192\n"
    )
    cfg = load_pool_config(_write_trusted_yaml(tmp_path, good_yaml, name="backends.yaml"))
    assert [n.backend for n in cfg.nodes] == ["llama-cpp", "llama-swap"]

    # Pausing llama-cpp emits no fake unload action; gaming on llama-swap uses /api/models/unload/<quoted>
    unloads: list[UnloadAction] = []
    sched = LocalPoolScheduler(cfg, unload_callback=unloads.append)
    sched.report_warm_models("cpp-node", [("m1", 8192)])
    sched.report_warm_models("swap-node", [("org/model:q4", 8192)])
    assert sched.pause_node("cpp-node") == []
    swap_unloads = sched.set_gaming_mode(True)
    assert len(swap_unloads) == 1
    assert swap_unloads[0].payload == {"path": "/api/models/unload/org%2Fmodel%3Aq4"}

    # Underscored backend names are rejected
    bad_backend = (
        "nodes:\n"
        "  - name: bad\n"
        "    url: http://127.0.0.1:11434\n"
        "    backend: llama_cpp\n"
        "    models:\n"
        "      - name: m1\n"
        "        num_ctx: 8192\n"
    )
    with pytest.raises(ConfigError, match="ollama, llama-cpp, llama-swap"):
        load_pool_config(_write_trusted_yaml(tmp_path, bad_backend, name="bad-backend.yaml"))

    # llama-cpp cannot carry gaming-yield because it does not support VRAM unload
    bad_yield = (
        "nodes:\n"
        "  - name: cpp-gaming\n"
        "    url: http://127.0.0.1:11434\n"
        "    backend: llama-cpp\n"
        "    tags: [gaming-yield]\n"
        "    models:\n"
        "      - name: m1\n"
        "        num_ctx: 8192\n"
    )
    with pytest.raises(ConfigError, match="unload-capable backend"):
        load_pool_config(_write_trusted_yaml(tmp_path, bad_yield, name="bad-yield.yaml"))


def test_public_optional_draft_returns_audited_busy_skip_when_saturated() -> None:
    cfg = LocalPoolConfig(
        nodes=(
            LocalNodeConfig(
                name="only-node",
                url="http://127.0.0.1:11434",
                backend="ollama",
                models=(ModelSpec("m1", 8192),),
                priority=10,
                max_concurrency=1,
            ),
        )
    )
    sched = LocalPoolScheduler(cfg)
    sched.enqueue(PoolJob("active-1", "m1", 8192, DataClass.PRIVATE, JobPriority.PRIVACY_REQUIRED))
    active_lease = sched.dispatch_next()
    assert isinstance(active_lease, DispatchLease)

    # Private job stays queued when node is saturated (does not busy-skip)
    sched.enqueue(PoolJob("priv-wait", "m1", 8192, DataClass.PRIVATE, JobPriority.PRIVACY_REQUIRED))
    assert sched.dispatch_next() is None
    assert sched.queue_status().queued == 1

    # Complete private jobs, saturate again, then test public optional-draft busy-skip
    sched.complete_job("active-1", success=True)
    priv_lease = sched.dispatch_next()
    assert isinstance(priv_lease, DispatchLease)
    assert priv_lease.job_id == "priv-wait"

    sched.enqueue(PoolJob("opt-skip", "m1", 8192, DataClass.PUBLIC, JobPriority.OPTIONAL_DRAFT))
    decision = sched.dispatch_next()
    assert isinstance(decision, BusySkipDecision)
    assert decision.exit_code == EXIT_BUSY
    assert decision.job_id == "opt-skip"
    assert decision.saturated_nodes == ("only-node",)


def test_six_state_availability_and_zero_sensitive_status_snapshot() -> None:
    empty_sched = LocalPoolScheduler(LocalPoolConfig(nodes=()))
    assert empty_sched.pool_availability() == NodeAvailability.UNCONFIGURED

    cfg = _two_node_config()
    sched = LocalPoolScheduler(cfg)
    assert sched.pool_availability() == NodeAvailability.READY

    sched.mark_node_unknown("workstation-gpu", True)
    ws_unk = next(n for n in sched.queue_status().nodes if n.name == "workstation-gpu")
    assert ws_unk.availability == NodeAvailability.UNKNOWN
    sched.mark_node_unknown("workstation-gpu", False)

    # Status snapshot must not expose URLs
    snap_repr = repr(sched.queue_status())
    assert "http://" not in snap_repr
    assert "127.0.0.1" not in snap_repr
