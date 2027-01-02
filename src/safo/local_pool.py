# SPDX-License-Identifier: Apache-2.0
"""Pure-Python multi-node local LLM pool scheduler, circuit breaker, and gaming-yield drain state machine."""

from __future__ import annotations

import heapq
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from safo.errors import SafoError
from safo.local_pool_config import LocalNodeConfig, LocalPoolConfig, NodeAvailability, NodeBackend

EXIT_BUSY = 75
GAMING_YIELD_TAG = "gaming-yield"


class DataClass(StrEnum):
    PRIVATE = "private"
    SENSITIVE = "sensitive"
    INTERNAL = "internal"
    PUBLIC = "public"


class JobPriority(StrEnum):
    PRIVACY_REQUIRED = "privacy-required"
    BULK_DIGEST = "bulk-digest"
    OPTIONAL_DRAFT = "optional-draft"


_PRIORITY_RANK: dict[JobPriority, int] = {
    JobPriority.PRIVACY_REQUIRED: 0,
    JobPriority.BULK_DIGEST: 1,
    JobPriority.OPTIONAL_DRAFT: 2,
}
_AVAIL_ORDER = (
    NodeAvailability.READY,
    NodeAvailability.BUSY,
    NodeAvailability.UNKNOWN,
    NodeAvailability.UNAVAILABLE,
    NodeAvailability.DISABLED,
)


class NodeDrainState(StrEnum):
    ACTIVE = "active"
    DRAINING = "draining"
    PAUSED = "paused"


class CircuitState(StrEnum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class PoolUnavailableError(SafoError):
    """No eligible healthy local node is available; fail closed with zero cloud fallback."""


@dataclass(frozen=True)
class PoolJob:
    """One unit of local LLM work submitted to the pool."""

    job_id: str
    model: str
    num_ctx: int
    data_class: DataClass
    priority: JobPriority

    def __post_init__(self) -> None:
        if not self.job_id or not self.job_id.strip():
            raise ValueError("job_id must be a non-empty string")
        if not self.model or not self.model.strip():
            raise ValueError("model must be a non-empty string")
        if isinstance(self.num_ctx, bool) or self.num_ctx < 1:
            raise ValueError("num_ctx must be a positive integer")


@dataclass(frozen=True)
class UnloadAction:
    node_name: str
    url: str
    backend: NodeBackend
    model: str
    payload: dict[str, Any]


@dataclass(frozen=True)
class DispatchLease:
    job_id: str
    node_name: str
    url: str
    backend: NodeBackend
    model: str
    num_ctx: int
    warm_hit: bool


@dataclass(frozen=True)
class BusySkipDecision:
    job_id: str
    reason: str
    exit_code: int = EXIT_BUSY
    data_class: DataClass = DataClass.PUBLIC
    priority: JobPriority = JobPriority.OPTIONAL_DRAFT
    saturated_nodes: tuple[str, ...] = ()


@dataclass(frozen=True)
class NodeRuntimeStatus:
    name: str
    backend: NodeBackend
    availability: NodeAvailability
    drain_state: NodeDrainState
    circuit_state: CircuitState
    active_jobs: int
    max_concurrency: int
    consecutive_failures: int
    warm_models: tuple[tuple[str, int], ...]
    tags: tuple[str, ...]


@dataclass(frozen=True)
class PoolStatusSnapshot:
    active: int
    queued: int
    gaming_mode: bool
    nodes: tuple[NodeRuntimeStatus, ...]


@dataclass
class _NodeRuntime:
    config: LocalNodeConfig
    drain_state: NodeDrainState
    paused_manually: bool = False
    active_jobs: int = 0
    active_leases: dict[str, tuple[str, int]] = field(default_factory=dict)
    warm_models: set[tuple[str, int]] = field(default_factory=set)
    consecutive_failures: int = 0
    circuit_state: CircuitState = CircuitState.CLOSED
    opened_at: float | None = None
    half_open_probe_job_id: str | None = None
    health_unknown: bool = False
    unloading: bool = False


def is_privacy_restricted(data_class: DataClass) -> bool:
    """Return True when data_class must stay strictly local and fail closed."""
    return data_class in (DataClass.PRIVATE, DataClass.SENSITIVE)


def _unload_payload(backend: NodeBackend, model: str) -> dict[str, Any]:
    return {"model": model, "keep_alive": 0} if backend == "ollama" else {"model": model, "action": "unload"}


class LocalPoolScheduler:
    """Thread-safe priority FIFO scheduler with warm affinity, circuit breakers, and gaming-yield drain."""

    def __init__(
        self,
        config: LocalPoolConfig,
        *,
        clock: Callable[[], float] | None = None,
        unload_callback: Callable[[UnloadAction], None] | None = None,
    ) -> None:
        self._config = config
        self._clock = clock if clock is not None else time.monotonic
        self._unload_callback = unload_callback
        self._lock = threading.RLock()
        self._gaming_mode = False
        self._seq = 0
        self._queue: list[tuple[int, int, PoolJob]] = []
        self._queued_ids: set[str] = set()
        self._job_to_node: dict[str, str] = {}
        self._nodes: dict[str, _NodeRuntime] = {
            n.name: _NodeRuntime(n, NodeDrainState.ACTIVE if n.enabled else NodeDrainState.PAUSED) for n in config.nodes
        }

    def _require_node(self, name: str) -> _NodeRuntime:
        node = self._nodes.get(name)
        if node is None:
            raise KeyError(f"unknown node: {name}")
        return node

    def _refresh_circuit(self, node: _NodeRuntime, now: float) -> None:
        if node.circuit_state != CircuitState.OPEN or node.opened_at is None:
            return
        if now - node.opened_at >= self._config.cooldown_seconds:
            node.circuit_state = CircuitState.HALF_OPEN
            node.half_open_probe_job_id = None

    def _collect_unload_actions(self, node: _NodeRuntime) -> list[UnloadAction]:
        if node.active_jobs != 0:
            return []
        actions = [
            UnloadAction(
                node.config.name, node.config.url, node.config.backend, m, _unload_payload(node.config.backend, m)
            )
            for m in sorted({model for model, _ctx in node.warm_models})
        ]
        if actions and self._unload_callback is not None:
            node.unloading = True
        return actions

    def _run_unloads(self, pending: list[UnloadAction]) -> list[UnloadAction]:
        if not pending or self._unload_callback is None:
            return pending
        node_names = {action.node_name for action in pending}
        completed: list[UnloadAction] = []
        try:
            for action in pending:
                self._unload_callback(action)
                with self._lock:
                    node = self._nodes[action.node_name]
                    node.warm_models = {(m, ctx) for m, ctx in node.warm_models if m != action.model}
                completed.append(action)
            return completed
        finally:
            with self._lock:
                for name in node_names:
                    self._nodes[name].unloading = False

    def report_warm_models(self, node_name: str, models: Iterable[tuple[str, int]]) -> None:
        with self._lock:
            node = self._require_node(node_name)
            node.warm_models = {(m, ctx) for m, ctx in models if node.config.supports(m, ctx)}

    def mark_node_unknown(self, node_name: str, unknown: bool = True) -> None:
        with self._lock:
            self._require_node(node_name).health_unknown = unknown

    def pause_node(self, node_name: str) -> list[UnloadAction]:
        """Immediately stop admitting new jobs to a node; unload VRAM once active_jobs == 0."""
        with self._lock:
            node = self._require_node(node_name)
            node.paused_manually = True
            if node.active_jobs > 0:
                node.drain_state = NodeDrainState.DRAINING
                return []
            node.drain_state = NodeDrainState.PAUSED
            pending = self._collect_unload_actions(node)
        return self._run_unloads(pending)

    def resume_node(self, node_name: str) -> None:
        """Resume a manually paused node if enabled and not held by active gaming mode."""
        with self._lock:
            node = self._require_node(node_name)
            node.paused_manually = False
            if not node.config.enabled:
                return
            if self._gaming_mode and GAMING_YIELD_TAG in node.config.tags:
                return
            node.drain_state = NodeDrainState.ACTIVE

    def set_gaming_mode(self, enabled: bool) -> list[UnloadAction]:
        """Toggle gaming mode: drain and unload gaming-yield nodes on True, re-admit on False."""
        pending: list[UnloadAction] = []
        with self._lock:
            self._gaming_mode = enabled
            for node in self._nodes.values():
                if GAMING_YIELD_TAG not in node.config.tags:
                    continue
                if enabled:
                    if node.active_jobs > 0:
                        node.drain_state = NodeDrainState.DRAINING
                    else:
                        node.drain_state = NodeDrainState.PAUSED
                        pending.extend(self._collect_unload_actions(node))
                elif node.config.enabled and not node.paused_manually:
                    node.drain_state = NodeDrainState.ACTIVE
        return self._run_unloads(pending)

    def enqueue(self, job: PoolJob) -> None:
        """Add a job to the priority FIFO queue."""
        with self._lock:
            if job.job_id in self._queued_ids or job.job_id in self._job_to_node:
                raise ValueError(f"duplicate active or queued job_id: {job.job_id}")
            effective = JobPriority.PRIVACY_REQUIRED if is_privacy_restricted(job.data_class) else job.priority
            self._seq += 1
            heapq.heappush(self._queue, (_PRIORITY_RANK[effective], self._seq, job))
            self._queued_ids.add(job.job_id)

    def _select_node(self, job: PoolJob, now: float) -> tuple[_NodeRuntime | None, tuple[str, ...]]:
        """Select the best eligible node or return (None, saturated_node_names)."""
        admitting: list[_NodeRuntime] = []
        ready: list[_NodeRuntime] = []
        for node in self._nodes.values():
            blocked = not node.config.enabled or node.drain_state != NodeDrainState.ACTIVE or node.health_unknown
            if not node.config.supports(job.model, job.num_ctx) or blocked or node.unloading:
                continue
            self._refresh_circuit(node, now)
            if node.circuit_state == CircuitState.OPEN:
                continue
            admitting.append(node)
            if node.circuit_state == CircuitState.HALF_OPEN and node.half_open_probe_job_id is not None:
                continue
            if node.active_jobs < node.config.max_concurrency:
                ready.append(node)

        if not admitting:
            return None, ()
        if not ready:
            return None, tuple(sorted(node.config.name for node in admitting))

        target = (job.model, job.num_ctx)
        ready.sort(
            key=lambda n: (
                0 if (self._config.prefer_warm_model and target in n.warm_models) else 1,
                -n.config.priority,
                n.active_jobs,
                n.config.name,
            )
        )
        return ready[0], ()

    def _restore_deferred(self, deferred: list[tuple[int, int, PoolJob]]) -> None:
        for item in deferred:
            heapq.heappush(self._queue, item)
            self._queued_ids.add(item[2].job_id)

    def dispatch_next(self) -> DispatchLease | BusySkipDecision | None:
        """Dispatch highest-priority runnable FIFO job; fail closed on unavailable, busy-skip saturated drafts."""
        with self._lock:
            if not self._queue:
                return None
            now = self._clock()
            deferred: list[tuple[int, int, PoolJob]] = []
            first_unavailable: PoolUnavailableError | None = None
            try:
                while self._queue:
                    rank, seq, job = heapq.heappop(self._queue)
                    self._queued_ids.discard(job.job_id)
                    selected, saturated = self._select_node(job, now)
                    if selected is None:
                        if not saturated:
                            deferred.append((rank, seq, job))
                            if first_unavailable is None:
                                first_unavailable = PoolUnavailableError(
                                    f"no healthy local node available for model '{job.model}' "
                                    f"(num_ctx={job.num_ctx}); failing closed with no cloud fallback"
                                )
                            continue
                        if job.priority == JobPriority.OPTIONAL_DRAFT and job.data_class == DataClass.PUBLIC:
                            return BusySkipDecision(
                                job.job_id,
                                "all eligible local nodes are saturated",
                                EXIT_BUSY,
                                job.data_class,
                                job.priority,
                                saturated,
                            )
                        deferred.append((rank, seq, job))
                        continue

                    target = (job.model, job.num_ctx)
                    warm_hit = target in selected.warm_models
                    selected.active_jobs += 1
                    selected.active_leases[job.job_id] = target
                    if selected.circuit_state == CircuitState.HALF_OPEN:
                        selected.half_open_probe_job_id = job.job_id
                    self._job_to_node[job.job_id] = selected.config.name
                    cfg = selected.config
                    return DispatchLease(job.job_id, cfg.name, cfg.url, cfg.backend, job.model, job.num_ctx, warm_hit)
                if first_unavailable is not None:
                    raise first_unavailable
                return None
            finally:
                self._restore_deferred(deferred)

    def complete_job(self, job_id: str, *, success: bool) -> list[UnloadAction]:
        """Release a job lease, update circuit breaker/warm state, and finish pending drain unloads."""
        pending: list[UnloadAction] = []
        with self._lock:
            node_name = self._job_to_node.pop(job_id, None)
            if node_name is None:
                raise KeyError(f"unknown active job_id: {job_id}")
            node = self._nodes[node_name]
            model_ctx = node.active_leases.pop(job_id)
            node.active_jobs -= 1

            if success:
                node.warm_models.add(model_ctx)
                if node.circuit_state == CircuitState.CLOSED:
                    node.consecutive_failures = 0
                elif node.circuit_state == CircuitState.HALF_OPEN and job_id == node.half_open_probe_job_id:
                    node.consecutive_failures = 0
                    node.circuit_state = CircuitState.CLOSED
                    node.opened_at = None
                    node.half_open_probe_job_id = None
            else:
                node.consecutive_failures += 1
                is_probe = node.circuit_state == CircuitState.HALF_OPEN and job_id == node.half_open_probe_job_id
                if is_probe or node.consecutive_failures >= self._config.failure_threshold:
                    node.circuit_state = CircuitState.OPEN
                    node.opened_at = self._clock()
                    node.half_open_probe_job_id = None

            if node.drain_state == NodeDrainState.DRAINING and node.active_jobs == 0:
                node.drain_state = NodeDrainState.PAUSED
                pending = self._collect_unload_actions(node)
        return self._run_unloads(pending)

    def _node_availability(self, node: _NodeRuntime, now: float) -> NodeAvailability:
        if not node.config.enabled or node.drain_state == NodeDrainState.PAUSED:
            return NodeAvailability.DISABLED
        if node.health_unknown:
            return NodeAvailability.UNKNOWN
        self._refresh_circuit(node, now)
        if node.circuit_state == CircuitState.OPEN:
            return NodeAvailability.UNAVAILABLE
        probe_busy = node.circuit_state == CircuitState.HALF_OPEN and node.half_open_probe_job_id is not None
        busy = (
            node.unloading
            or node.drain_state == NodeDrainState.DRAINING
            or node.active_jobs >= node.config.max_concurrency
        )
        return NodeAvailability.BUSY if (busy or probe_busy) else NodeAvailability.READY

    def pool_availability(self) -> NodeAvailability:
        with self._lock:
            if not self._config.is_configured:
                return NodeAvailability.UNCONFIGURED
            now = self._clock()
            states = {self._node_availability(node, now) for node in self._nodes.values()}
            return next((s for s in _AVAIL_ORDER if s in states), NodeAvailability.UNCONFIGURED)

    def queue_status(self) -> PoolStatusSnapshot:
        with self._lock:
            now = self._clock()
            nodes = tuple(
                NodeRuntimeStatus(
                    n.config.name,
                    n.config.backend,
                    self._node_availability(n, now),
                    n.drain_state,
                    n.circuit_state,
                    n.active_jobs,
                    n.config.max_concurrency,
                    n.consecutive_failures,
                    tuple(sorted(n.warm_models)),
                    tuple(sorted(n.config.tags)),
                )
                for n in self._nodes.values()
            )
            return PoolStatusSnapshot(sum(n.active_jobs for n in nodes), len(self._queue), self._gaming_mode, nodes)
