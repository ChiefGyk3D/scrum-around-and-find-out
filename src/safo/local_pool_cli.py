# SPDX-License-Identifier: Apache-2.0
"""Thin CLI handler for `safo local pool` subcommands (`status`, `pause`, `resume`, `gaming on|off`).

Manages persisted control state atomically (under flock) and projects offline config + state.
Live runtime probing and active unload dispatch wire in PR 3. Never emits URLs, credentials,
or prompt text in either text or JSON output.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from safo.context import LocalContext
from safo.errors import EXIT_OK, ConfigError
from safo.local_pool import LocalPoolScheduler, NodeRuntimeStatus, PoolStatusSnapshot
from safo.local_pool_config import (
    GAMING_YIELD_TAG,
    UNLOAD_CAPABLE_BACKENDS,
    LocalNodeConfig,
    LocalPoolConfig,
    NodeAvailability,
    default_pool_config_path,
    load_pool_config,
)
from safo.local_pool_state import (
    LocalPoolState,
    apply_state_to_scheduler,
    default_pool_state_path,
    format_utc_timestamp,
    load_pool_state,
    mutate_pool_state,
)

ALWAYS_ON_TAG = "always-on"
_DISALLOWED_ATTRS = ("shape", "prompt_file", "endpoint", "model", "num_ctx", "think", "timeout", "card", "log", "days")


def _safe_label(value: str) -> str:
    return "<redacted-url>" if "://" in value else value


def _reject_unrelated_flags(args: argparse.Namespace) -> None:
    for attr in _DISALLOWED_ATTRS:
        if getattr(args, attr, None) not in (None, "", False):
            raise ConfigError(f"--{attr.replace('_', '-')} is not valid for `safo local pool`")


def _resolve_paths(ctx: LocalContext, args: argparse.Namespace) -> tuple[Path, Path]:
    cfg_raw = getattr(args, "config", "") or ""
    state_raw = getattr(args, "state", "") or ""
    return (
        Path(cfg_raw) if cfg_raw else default_pool_config_path(ctx.home),
        Path(state_raw) if state_raw else default_pool_state_path(ctx.home),
    )


def _emit_json(ctx: LocalContext, payload: dict[str, Any]) -> None:
    ctx.say(json.dumps(payload, separators=(",", ":")).replace("::", ":\\u003a"))


def _emit_warnings(ctx: LocalContext, warnings: list[str]) -> None:
    for warning in warnings:
        ctx.say(f"warning: {warning}")


def _node_dict(node: NodeRuntimeStatus) -> dict[str, Any]:
    return {
        "name": _safe_label(node.name),
        "backend": node.backend,
        "availability": node.availability.value,
        "drain_state": node.drain_state.value,
        "circuit_state": node.circuit_state.value,
        "active_jobs": node.active_jobs,
        "max_concurrency": node.max_concurrency,
        "tags": list(node.tags),
        "unload_capable": node.backend in UNLOAD_CAPABLE_BACKENDS,
    }


def _planned_unloads_for_node(node: LocalNodeConfig) -> list[dict[str, Any]]:
    if node.backend not in UNLOAD_CAPABLE_BACKENDS:
        return []
    return [
        {"node": _safe_label(node.name), "backend": node.backend, "model": _safe_label(m)}
        for m in sorted({s.name for s in node.models})
    ]


def _gaming_warnings(snapshot: PoolStatusSnapshot) -> list[str]:
    if not snapshot.gaming_mode:
        return []
    ready_always_on = [
        n for n in snapshot.nodes if ALWAYS_ON_TAG in n.tags and n.availability == NodeAvailability.READY
    ]
    if ready_always_on:
        return []
    return [
        "gaming mode is ON with zero healthy always-on nodes remaining; "
        "private and sensitive work will fail closed with no cloud fallback"
    ]


def _find_node(config: LocalPoolConfig, node_name: str) -> LocalNodeConfig:
    for node in config.nodes:
        if node.name == node_name:
            return node
    raise ConfigError(f"unknown pool node '{_safe_label(node_name)}'")


def _cmd_status(ctx: LocalContext, config: LocalPoolConfig, state_path: Path, *, as_json: bool) -> int:
    state = load_pool_state(state_path)
    scheduler = LocalPoolScheduler(config)
    diagnostics = apply_state_to_scheduler(scheduler, state)
    snapshot = scheduler.queue_status()
    warnings = [*diagnostics, *_gaming_warnings(snapshot)]
    payload: dict[str, Any] = {
        "action": "status",
        "availability": scheduler.pool_availability().value,
        "active": snapshot.active,
        "queued": snapshot.queued,
        "gaming_mode": snapshot.gaming_mode,
        "paused_nodes": [_safe_label(n) for n in state.paused_nodes],
        "updated_at": state.updated_at,
        "live_health_probed": False,
        "unload_dispatched": False,
        "warnings": warnings,
        "nodes": [_node_dict(node) for node in snapshot.nodes],
    }
    if as_json:
        _emit_json(ctx, payload)
        return EXIT_OK

    mode = "on" if snapshot.gaming_mode else "off"
    ctx.say(
        f"pool: availability={payload['availability']} active={snapshot.active} "
        f"queued={snapshot.queued} gaming_mode={mode} (persisted state; live health not probed)"
    )
    _emit_warnings(ctx, warnings)
    if not payload["nodes"]:
        ctx.say("  (no nodes configured)")
        return EXIT_OK
    for node in payload["nodes"]:
        tags = ",".join(node["tags"]) if node["tags"] else "none"
        unload = "yes" if node["unload_capable"] else "no"
        ctx.say(
            f"  {node['name']}  backend={node['backend']}  "
            f"state={node['availability']}/{node['drain_state']}  tags={tags}  unload_capable={unload}"
        )
    return EXIT_OK


def _cmd_node_toggle(
    ctx: LocalContext,
    config: LocalPoolConfig,
    state_path: Path,
    node_name: str,
    *,
    pause: bool,
    as_json: bool,
) -> int:
    node_cfg = _find_node(config, node_name)
    stamp = format_utc_timestamp(ctx.now)

    def _mutate(current: LocalPoolState) -> LocalPoolState:
        paused = (
            tuple(sorted({*current.paused_nodes, node_name}))
            if pause
            else tuple(sorted(n for n in current.paused_nodes if n != node_name))
        )
        return LocalPoolState(gaming_mode=current.gaming_mode, paused_nodes=paused, updated_at=stamp)

    new_state = mutate_pool_state(state_path, _mutate, dry_run=ctx.dry_run)
    scheduler = LocalPoolScheduler(config)
    diagnostics = apply_state_to_scheduler(scheduler, new_state)
    snapshot = scheduler.queue_status()
    node_status = next(n for n in snapshot.nodes if n.name == node_name)
    unload_actions = _planned_unloads_for_node(node_cfg) if pause else []
    warnings = [*diagnostics, *_gaming_warnings(snapshot)]
    action = "pause" if pause else "resume"
    payload: dict[str, Any] = {
        "action": action,
        "node": _safe_label(node_name),
        "availability": node_status.availability.value,
        "drain_state": node_status.drain_state.value,
        "gaming_mode": new_state.gaming_mode,
        "paused_nodes": [_safe_label(n) for n in new_state.paused_nodes],
        "updated_at": new_state.updated_at,
        "live_health_probed": False,
        "unload_dispatched": False,
        "dry_run": ctx.dry_run,
        "warnings": warnings,
    }
    if pause:
        payload["unload_actions"] = unload_actions
    if as_json:
        _emit_json(ctx, payload)
        return EXIT_OK

    verb = f"dry run: would {action}" if ctx.dry_run else f"{action}d"
    extra = f", planned_unload_actions={len(unload_actions)}" if pause else ""
    ctx.say(
        f"{verb} node '{_safe_label(node_name)}' "
        f"(state={node_status.availability.value}/{node_status.drain_state.value}{extra})"
    )
    _emit_warnings(ctx, warnings)
    return EXIT_OK


def _cmd_gaming(
    ctx: LocalContext,
    config: LocalPoolConfig,
    state_path: Path,
    mode_arg: str,
    *,
    as_json: bool,
) -> int:
    if mode_arg not in ("on", "off"):
        raise ConfigError("`safo local pool gaming` requires 'on' or 'off'")
    enabled = mode_arg == "on"
    stamp = format_utc_timestamp(ctx.now)

    def _mutate(current: LocalPoolState) -> LocalPoolState:
        return LocalPoolState(gaming_mode=enabled, paused_nodes=current.paused_nodes, updated_at=stamp)

    new_state = mutate_pool_state(state_path, _mutate, dry_run=ctx.dry_run)
    scheduler = LocalPoolScheduler(config)
    diagnostics = apply_state_to_scheduler(scheduler, new_state)
    snapshot = scheduler.queue_status()
    yield_nodes = sorted(_safe_label(n.name) for n in config.nodes if n.enabled and GAMING_YIELD_TAG in n.tags)
    resumed_yield = (
        []
        if enabled
        else sorted(
            _safe_label(n.name)
            for n in snapshot.nodes
            if GAMING_YIELD_TAG in n.tags and n.availability == NodeAvailability.READY
        )
    )
    always_on_ready = sorted(
        _safe_label(n.name)
        for n in snapshot.nodes
        if ALWAYS_ON_TAG in n.tags and n.availability == NodeAvailability.READY
    )
    unload_actions = [
        act
        for node_cfg in config.nodes
        if enabled and node_cfg.enabled and GAMING_YIELD_TAG in node_cfg.tags
        for act in _planned_unloads_for_node(node_cfg)
    ]
    warnings = [*diagnostics, *_gaming_warnings(snapshot)]
    payload: dict[str, Any] = {
        "action": "gaming",
        "gaming_mode": enabled,
        "yielded_nodes": yield_nodes if enabled else [],
        "resumed_yield_nodes": resumed_yield,
        "always_on_ready_nodes": always_on_ready,
        "unload_actions": unload_actions,
        "unload_dispatched": False,
        "live_health_probed": False,
        "paused_nodes": [_safe_label(n) for n in new_state.paused_nodes],
        "updated_at": new_state.updated_at,
        "dry_run": ctx.dry_run,
        "warnings": warnings,
    }
    if as_json:
        _emit_json(ctx, payload)
        return EXIT_OK

    prefix = "dry run: would set" if ctx.dry_run else "set"
    yield_text = ", ".join(yield_nodes) if yield_nodes else "none"
    always_on_text = ", ".join(always_on_ready) if always_on_ready else "none"
    ctx.say(
        f"{prefix} gaming_mode={mode_arg} "
        f"(gaming-yield: {yield_text}; ready always-on: {always_on_text}; planned_unload_actions={len(unload_actions)})"
    )
    _emit_warnings(ctx, warnings)
    return EXIT_OK


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    """Dispatch `safo local pool <status|pause|resume|gaming>`."""
    _reject_unrelated_flags(args)
    pool_args: list[str] = list(getattr(args, "pool_args", []) or [])
    if not pool_args:
        raise ConfigError("`safo local pool` requires a subcommand: status, pause <node>, resume <node>, gaming on|off")

    subcommand, rest = pool_args[0], pool_args[1:]
    cfg_path, state_path = _resolve_paths(ctx, args)
    config = load_pool_config(cfg_path)
    as_json = bool(getattr(args, "json", False))

    if subcommand == "status":
        if rest:
            raise ConfigError("`safo local pool status` takes no extra positional arguments")
        return _cmd_status(ctx, config, state_path, as_json=as_json)
    if subcommand in ("pause", "resume"):
        if len(rest) != 1:
            raise ConfigError(f"`safo local pool {subcommand}` requires exactly one <node> argument")
        return _cmd_node_toggle(ctx, config, state_path, rest[0], pause=(subcommand == "pause"), as_json=as_json)
    if subcommand == "gaming":
        if len(rest) != 1:
            raise ConfigError("`safo local pool gaming` requires exactly one argument: on or off")
        return _cmd_gaming(ctx, config, state_path, rest[0], as_json=as_json)

    raise ConfigError(f"unknown pool subcommand '{subcommand}'; expected one of: status, pause, resume, gaming")
