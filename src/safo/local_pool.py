# SPDX-License-Identifier: Apache-2.0
"""Pure-Python multi-node local LLM pool scheduler, circuit breaker, and gaming-yield drain state machine.

Enforces:
- Priority FIFO queueing (`privacy-required` > `bulk-digest` > `optional-draft`).
- Warm-model affinity routing preferring nodes with `(model, num_ctx)` warm in VRAM.
- Per-node concurrency bounds and circuit-breaker failover with bounded half-open cooldown recovery.
- Instant `pause`/`resume` and `gaming on|off` drain with deferred `keep_alive: 0` VRAM unload once active == 0.
- Fail-closed privacy (`private`/`sensitive` never spill to cloud) and audited busy-skip (exit 75) for
  saturated `public` `optional-draft` work.
"""

from __future__ import annotations

import heapq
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
    half_open_probe_in_flight: bool = False
    health_unknown: bool = False


def is_privacy_restricted(data_class: DataClass) -> bool:
    """Return True when data_class must stay strictly local and fail closed."""
    return data_class in (DataClass.PRIVATE, DataClass.SENSITIVE)


def _unload_payload(backend: NodeBackend, model: str) -> dict[str, Any]:
    if backend == "ollama":
        return {"model": model, "keep_alive": 0}
    return {"model": model, "action": "unload"}


class LocalPoolScheduler:
    """Priority FIFO scheduler with warm affinity, circuit breakers, and gaming-yield drain."""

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
        self._gaming_mode = False
        self._seq = 0
        self._queue: list[tuple[int, int, PoolJob]] = []
        self._queued_ids: set[str] = set()
        self._job_to_node: dict[str, str] = {}
        self._nodes: dict[str, _NodeRuntime] = {
            node.name: _NodeRuntime(
                config=node,
                drain_state=NodeDrainState.ACTIVE if node.enabled else NodeDrainState.PAUSED,
            )
            for node in config.nodes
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
            node.half_open_probe_in_flight = False

    def _emit_unloads(self, node: _NodeRuntime) -> list[UnloadAction]:
        if node.active_jobs != 0:
            return []
        models = sorted({model for model, _ctx in node.warm_models})
        node.warm_models.clear()
        actions: list[UnloadAction] = []
        for model in models:
            action = UnloadAction(
                node_name=node.config.name,
                url=node.config.url,
                backend=node.config.backend,
                model=model,
                payload=_unload_payload(node.config.backend, model),
            )
            if self._unload_callback is not None:
                self._unload_callback(action)
            actions.append(action)
        return actions

    def report_warm_models(self, node_name: str, models: Iterable[tuple[str, int]]) -> None:
        """Update the set of (model, num_ctx) pairs currently warm in VRAM on a node."""
        node = self._require_node(node_name)
        node.warm_models = {(m, ctx) for m, ctx in models if node.config.supports(m, ctx)}

    def mark_node_unknown(self, node_name: str, unknown: bool = True) -> None:
        """Mark a node's health state as unknown (blocks admission until cleared)."""
        node = self._require_node(node_name)
        node.health_unknown = unknown

    def pause_node(self, node_name: str) -> list[UnloadAction]:
        """Immediately stop admitting new jobs to a node; unload VRAM once active_jobs == 0."""
        node = self._require_node(node_name)
        node.paused_manually = True
        if node.active_jobs > 0:
            node.drain_state = NodeDrainState.DRAINING
            return []
        node.drain_state = NodeDrainState.PAUSED
        return self._emit_unloads(node)

    def resume_node(self, node_name: str) -> None:
        """Resume a manually paused node if enabled and not held by active gaming mode."""
        node = self._require_node(node_name)
        node.paused_manually = False
        if not node.config.enabled:
            return
        if self._gaming_mode and GAMING_YIELD_TAG in node.config.tags:
            return
        node.drain_state = NodeDrainState.ACTIVE

    def set_gaming_mode(self, enabled: bool) -> list[UnloadAction]:
        """Toggle gaming mode: drain and unload gaming-yield nodes on True, re-admit on False."""
        self._gaming_mode = enabled
        actions: list[UnloadAction] = []
        for node in self._nodes.values():
            if GAMING_YIELD_TAG not in node.config.tags:
                continue
            if enabled:
                if node.active_jobs > 0:
                    node.drain_state = NodeDrainState.DRAINING
                else:
                    node.drain_state = NodeDrainState.PAUSED
                    actions.extend(self._emit_unloads(node))
            elif node.config.enabled and not node.paused_manually:
                node.drain_state = NodeDrainState.ACTIVE
        return actions

    def enqueue(self, job: PoolJob) -> None:
        """Add a job to the priority FIFO queue."""
        if job.job_id in self._queued_ids or job.job_id in self._job_to_node:
            raise ValueError(f"duplicate active or queued job_id: {job.job_id}")
        effective_priority = JobPriority.PRIVACY_REQUIRED if is_privacy_restricted(job.data_class) else job.priority
        rank = _PRIORITY_RANK[effective_priority]
        self._seq += 1
        heapq.heappush(self._queue, (rank, self._seq, job))
        self._queued_ids.add(job.job_id)

    def _select_node(self, job: PoolJob, now: float) -> tuple[_NodeRuntime | None, tuple[str, ...]]:
        """Select the best eligible node or return (None, saturated_node_names)."""
        admitting: list[_NodeRuntime] = []
        ready_candidates: list[_NodeRuntime] = []
        for node in self._nodes.values():
            if not node.config.supports(job.model, job.num_ctx):
                continue
            if not node.config.enabled or node.drain_state != NodeDrainState.ACTIVE or node.health_unknown:
                continue
            self._refresh_circuit(node, now)
            if node.circuit_state == CircuitState.OPEN:
                continue
            admitting.append(node)
            if node.circuit_state == CircuitState.HALF_OPEN and node.half_open_probe_in_flight:
                continue
            if node.active_jobs < node.config.max_concurrency:
                ready_candidates.append(node)

        if not admitting:
            return None, ()
        if not ready_candidates:
            return None, tuple(sorted(node.config.name for node in admitting))

        target = (job.model, job.num_ctx)
        ready_candidates.sort(
            key=lambda n: (
                0 if (self._config.prefer_warm_model and target in n.warm_models) else 1,
                -n.config.priority,
                n.active_jobs,
                n.config.name,
            )
        )
        return ready_candidates[0], ()

    def dispatch_next(self) -> DispatchLease | BusySkipDecision | None:
        """Dispatch highest-priority FIFO job; fail closed on private/unavailable, busy-skip saturated public drafts."""
        if not self._queue:
            return None
        rank, seq, job = heapq.heappop(self._queue)
        self._queued_ids.discard(job.job_id)

        now = self._clock()
        selected, saturated = self._select_node(job, now)

        if selected is None:
            if not saturated:
                raise PoolUnavailableError(
                    f"no healthy local node available for model '{job.model}' (num_ctx={job.num_ctx}); "
                    "failing closed with no cloud fallback"
                )
            if job.priority == JobPriority.OPTIONAL_DRAFT and job.data_class == DataClass.PUBLIC:
                return BusySkipDecision(
                    job_id=job.job_id,
                    reason="all eligible local nodes are saturated",
                    exit_code=EXIT_BUSY,
                    data_class=job.data_class,
                    priority=job.priority,
                    saturated_nodes=saturated,
                )
            heapq.heappush(self._queue, (rank, seq, job))
            self._queued_ids.add(job.job_id)
            return None

        target = (job.model, job.num_ctx)
        warm_hit = target in selected.warm_models
        selected.active_jobs += 1
        selected.active_leases[job.job_id] = target
        if selected.circuit_state == CircuitState.HALF_OPEN:
            selected.half_open_probe_in_flight = True
        self._job_to_node[job.job_id] = selected.config.name

        return DispatchLease(
            job_id=job.job_id,
            node_name=selected.config.name,
            url=selected.config.url,
            backend=selected.config.backend,
            model=job.model,
            num_ctx=job.num_ctx,
            warm_hit=warm_hit,
        )

    def complete_job(self, job_id: str, *, success: bool) -> list[UnloadAction]:
        """Release a job lease, update circuit breaker/warm state, and finish pending drain unloads."""
        node_name = self._job_to_node.pop(job_id, None)
        if node_name is None:
            raise KeyError(f"unknown active job_id: {job_id}")
        node = self._nodes[node_name]
        model_ctx = node.active_leases.pop(job_id)
        node.active_jobs -= 1

        if success:
            node.warm_models.add(model_ctx)
            node.consecutive_failures = 0
            node.circuit_state = CircuitState.CLOSED
            node.opened_at = None
            node.half_open_probe_in_flight = False
        else:
            node.consecutive_failures += 1
            if (
                node.circuit_state == CircuitState.HALF_OPEN
                or node.consecutive_failures >= self._config.failure_threshold
            ):
                node.circuit_state = CircuitState.OPEN
                node.opened_at = self._clock()
                node.half_open_probe_in_flight = False

        if node.drain_state == NodeDrainState.DRAINING and node.active_jobs == 0:
            node.drain_state = NodeDrainState.PAUSED
            return self._emit_unloads(node)
        return []

    def _node_availability(self, node: _NodeRuntime, now: float) -> NodeAvailability:
        if not node.config.enabled:
            return NodeAvailability.DISABLED
        if node.drain_state == NodeDrainState.PAUSED:
            return NodeAvailability.DISABLED
        if node.health_unknown:
            return NodeAvailability.UNKNOWN
        self._refresh_circuit(node, now)
        if node.circuit_state == CircuitState.OPEN:
            return NodeAvailability.UNAVAILABLE
        if (
            node.drain_state == NodeDrainState.DRAINING
            or node.active_jobs >= node.config.max_concurrency
            or (node.circuit_state == CircuitState.HALF_OPEN and node.half_open_probe_in_flight)
        ):
            return NodeAvailability.BUSY
        return NodeAvailability.READY

    def pool_availability(self) -> NodeAvailability:
        """Summarize overall pool availability using the explicit 6-state enum."""
        if not self._config.is_configured:
            return NodeAvailability.UNCONFIGURED
        now = self._clock()
        states = {self._node_availability(node, now) for node in self._nodes.values()}
        priority_order = (
            NodeAvailability.READY,
            NodeAvailability.BUSY,
            NodeAvailability.UNKNOWN,
            NodeAvailability.UNAVAILABLE,
            NodeAvailability.DISABLED,
        )
        return next((s for s in priority_order if s in states), NodeAvailability.UNCONFIGURED)

    def queue_status(self) -> PoolStatusSnapshot:
        """Return a read-only status snapshot with zero sensitive data."""
        now = self._clock()
        nodes = tuple(
            NodeRuntimeStatus(
                name=n.config.name,
                backend=n.config.backend,
                availability=self._node_availability(n, now),
                drain_state=n.drain_state,
                circuit_state=n.circuit_state,
                active_jobs=n.active_jobs,
                max_concurrency=n.config.max_concurrency,
                consecutive_failures=n.consecutive_failures,
                warm_models=tuple(sorted(n.warm_models)),
                tags=tuple(sorted(n.config.tags)),
            )
            for n in self._nodes.values()
        )
        return PoolStatusSnapshot(
            active=sum(n.active_jobs for n in nodes),
            queued=len(self._queue),
            gaming_mode=self._gaming_mode,
            nodes=nodes,
        )
