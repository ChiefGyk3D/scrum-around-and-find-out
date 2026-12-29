# SPDX-License-Identifier: Apache-2.0
"""registry: verify installed skills, hooks, plugins, MCP definitions, and binaries against 0600 SHA-256 pins.

safo registry verify [--manifest PATH] [--json]
"""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict

from safo import tools_registry
from safo.context import LocalContext
from safo.errors import EXIT_OK
from safo.modes import LocalMode, register_local


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = __doc__
    sub = parser.add_subparsers(dest="action", required=True)

    verify = sub.add_parser(
        "verify",
        help="hash installed skills, hooks, plugins, MCP definitions, and binaries against 0600 manifest pins",
    )
    verify.add_argument(
        "--manifest",
        default="",
        help="0600 approved-tools JSON manifest path (default: ~/.config/safo/approved-tools.json)",
    )
    verify.add_argument("--json", dest="as_json", action="store_true", help="emit JSON output")


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    manifest_path = (
        tools_registry._validate_file_path(args.manifest, "--manifest", env=ctx.env)
        if args.manifest
        else tools_registry.default_manifest_path(ctx.env)
    )
    manifest = tools_registry.load_manifest(manifest_path, required=True, include_defaults=False)
    results, exit_code = tools_registry.verify_registry(manifest, ctx.env)
    if args.as_json:
        payload = {
            "ok": exit_code == EXIT_OK,
            "manifest": str(manifest_path),
            "results": [asdict(r) for r in results],
        }
        ctx.say(json.dumps(payload, sort_keys=True, separators=(",", ":")).replace("::", ":\\u003a"))
        return exit_code

    if not results:
        ctx.say("OK: manifest contains no pinned artifacts to verify")
        return EXIT_OK

    for r in results:
        suffix = f" ({r.detail})" if r.detail else ""
        ctx.say(f"{r.status:<10} {r.kind:<8} {r.id:<36} {r.path}{suffix}")
    return exit_code


register_local(
    LocalMode(
        "registry",
        "Verify installed skills, hooks, plugins, MCP definitions, and binaries against pinned SHA-256 digests",
        add_arguments,
        run,
    )
)
