# SPDX-License-Identifier: Apache-2.0
"""tools: out-of-band release cooldown checks, offline startup advisory, and post-upgrade CLI verification.

safo tools check [--tool NAME] [--cooldown-days N] [--timeout S] [--json]
safo tools advisory [--cooldown-days N] [--json]
safo tools verify [TOOL] [--json]
"""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

from safo import tools_registry
from safo.context import LocalContext
from safo.errors import EXIT_DRIFT, EXIT_OK
from safo.modes import LocalMode, register_local


def _add_path_options(parser: argparse.ArgumentParser, *, include_cache: bool) -> None:
    parser.add_argument(
        "--manifest",
        default="",
        help="0600 approved-tools JSON manifest path (default: ~/.config/safo/approved-tools.json)",
    )
    if include_cache:
        parser.add_argument(
            "--cache",
            default="",
            help="0600 tool-updates cache JSON path (default: ~/.local/state/safo/tool-updates-cache.json)",
        )


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = __doc__
    sub = parser.add_subparsers(dest="action", required=True)

    check = sub.add_parser(
        "check",
        help="query upstream release dates out-of-band and update the 0600 local cooldown cache",
    )
    _add_path_options(check, include_cache=True)
    check.add_argument(
        "--cooldown-days",
        type=int,
        default=None,
        help=f"release cooldown window in days (default: manifest setting or {tools_registry.DEFAULT_COOLDOWN_DAYS})",
    )
    check.add_argument(
        "--timeout",
        type=float,
        default=tools_registry.DEFAULT_HTTP_TIMEOUT_SECONDS,
        help=f"per-request upstream timeout in seconds (default: {tools_registry.DEFAULT_HTTP_TIMEOUT_SECONDS:g})",
    )
    check.add_argument(
        "--tool",
        action="append",
        default=[],
        help="limit check to one or more named tools (repeatable)",
    )
    check.add_argument("--json", dest="as_json", action="store_true", help="emit JSON output")

    advisory = sub.add_parser(
        "advisory",
        help="strictly offline, non-blocking cache reader printing one concise line only past cooldown",
    )
    _add_path_options(advisory, include_cache=True)
    advisory.add_argument(
        "--cooldown-days",
        type=int,
        default=None,
        help="override cooldown window in days",
    )
    advisory.add_argument("--json", dest="as_json", action="store_true", help="emit JSON output")

    verify = sub.add_parser(
        "verify",
        help="run live --version and --help flag/subcommand contract checks against expected pins",
    )
    _add_path_options(verify, include_cache=False)
    verify.add_argument(
        "tool",
        nargs="?",
        default="",
        help="optional single tool name to verify (default: all configured tools)",
    )
    verify.add_argument("--json", dest="as_json", action="store_true", help="emit JSON output")


def _resolve_paths(ctx: LocalContext, args: argparse.Namespace, *, need_cache: bool) -> tuple[Path, Path]:
    raw_manifest = str(getattr(args, "manifest", "") or "")
    manifest_path = (
        tools_registry._validate_file_path(raw_manifest, "--manifest", env=ctx.env)
        if raw_manifest
        else tools_registry.default_manifest_path(ctx.env)
    )
    raw_cache = str(getattr(args, "cache", "") or "") if need_cache else ""
    cache_path = (
        tools_registry._validate_file_path(raw_cache, "--cache", env=ctx.env)
        if raw_cache
        else tools_registry.default_cache_path(ctx.env)
    )
    return manifest_path, cache_path


def _run_check(ctx: LocalContext, args: argparse.Namespace) -> int:
    manifest_path, cache_path = _resolve_paths(ctx, args, need_cache=True)
    manifest = tools_registry.load_manifest(manifest_path, required=False)
    cache = tools_registry.check_updates(
        manifest,
        ctx.env,
        cache_path=cache_path,
        now=ctx.now,
        cooldown_days=args.cooldown_days,
        timeout=args.timeout,
        only_tools=args.tool,
        runner=ctx.run,
    )
    checked_names = set(args.tool) if args.tool else set(cache.tools)
    has_unavailable = any(entry.status == "unavailable" for name, entry in cache.tools.items() if name in checked_names)
    exit_code = EXIT_DRIFT if has_unavailable else EXIT_OK
    if args.as_json:
        payload: dict[str, Any] = {
            "ok": not has_unavailable,
            "schema_version": cache.schema_version,
            "checked_at": cache.checked_at,
            "cooldown_days": cache.cooldown_days,
            "cache_path": str(cache_path),
            "tools": {name: asdict(entry) for name, entry in sorted(cache.tools.items())},
        }
        ctx.say(json.dumps(payload, sort_keys=True, separators=(",", ":")).replace("::", ":\\u003a"))
        return exit_code

    for name, entry in sorted(cache.tools.items()):
        installed = entry.installed_version or "-"
        latest = entry.latest_version or "-"
        detail = f" ({entry.error})" if entry.error else ""
        ctx.say(f"{entry.status:<20} {name:<16} installed={installed} latest={latest}{detail}")
    return exit_code


def _run_advisory(ctx: LocalContext, args: argparse.Namespace) -> int:
    manifest_path, cache_path = _resolve_paths(ctx, args, need_cache=True)
    report = tools_registry.read_advisory(
        manifest_path=manifest_path,
        cache_path=cache_path,
        now=ctx.now,
        cooldown_days=args.cooldown_days,
    )
    if args.as_json:
        payload = {
            "status": report.status,
            "line": report.line,
            "diagnostic": report.diagnostic,
            "advisories": [asdict(item) for item in report.advisories],
        }
        ctx.say(json.dumps(payload, sort_keys=True, separators=(",", ":")).replace("::", ":\\u003a"))
        return EXIT_OK

    if report.diagnostic:
        ctx.warn(f"safo tools advisory: {report.diagnostic}")
    if report.line:
        ctx.say(report.line)
    return EXIT_OK


def _run_verify(ctx: LocalContext, args: argparse.Namespace) -> int:
    manifest_path, _ = _resolve_paths(ctx, args, need_cache=False)
    manifest = tools_registry.load_manifest(manifest_path, required=False)
    selected = [args.tool] if args.tool else []
    results, exit_code = tools_registry.verify_tools(manifest, ctx.env, tool_names=selected, runner=ctx.run)
    if args.as_json:
        payload = {
            "ok": exit_code == EXIT_OK,
            "results": [asdict(r) for r in results],
        }
        ctx.say(json.dumps(payload, sort_keys=True, separators=(",", ":")).replace("::", ":\\u003a"))
        return exit_code

    for r in results:
        ver = r.installed_version or "-"
        suffix = f" ({'; '.join(r.issues)})" if r.issues else ""
        ctx.say(f"{r.status:<12} {r.name:<16} version={ver}{suffix}")
    return exit_code


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    if args.action == "check":
        return _run_check(ctx, args)
    if args.action == "advisory":
        return _run_advisory(ctx, args)
    return _run_verify(ctx, args)


register_local(
    LocalMode(
        "tools",
        "Check upstream tool cooldowns, read offline update advisories, and verify CLI flag contracts",
        add_arguments,
        run,
    )
)
