# SPDX-License-Identifier: Apache-2.0
"""`safo context-index`: per-swarm read-only shared context bundle builder and verifier (Gap 29, #1305)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from safo import context_index, stdout_dlp
from safo.context import LocalContext
from safo.dlp_policy import DATA_CLASSES, PathPolicy, validate_path_glob
from safo.errors import ConfigError
from safo.modes import LocalMode, register_local
from safo.schema import Reader


def _emit_json(ctx: LocalContext, payload: dict[str, Any]) -> None:
    # Encode `::` as valid JSON unicode escape so safo.output.line never rewrites it into invalid `\x3a`.
    ctx.say(json.dumps(payload, sort_keys=True).replace("::", ":\\u003a"))


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = (
        "Build, verify, and read per-swarm read-only SHA-256 content-addressed shared context bundles "
        "(repo-confined, DLP-filtered, deterministic Tier-0 symbol outlines)."
    )
    sub = parser.add_subparsers(dest="ci_action", required=True)

    p_build = sub.add_parser("build", help="build a read-only shared context bundle for a swarm")
    p_build.add_argument("--swarm-id", required=True, help="swarm identifier ([A-Za-z0-9][A-Za-z0-9._-]{0,63})")
    p_build.add_argument("--repo", default=".", help="repository root directory to index (default: current directory)")
    p_build.add_argument("--out", required=True, help="empty output directory (outside --repo) for the bundle")
    p_build.add_argument(
        "--data-class",
        choices=DATA_CLASSES,
        default="private",
        help="data classification boundary (default: private, fail-closed)",
    )
    p_build.add_argument(
        "--include",
        action="append",
        default=[],
        help="optional explicit repo-relative file path to index (repeatable)",
    )
    p_build.add_argument(
        "--issues-json",
        default="",
        help="optional path to a JSON array of cached issue/PR objects (DLP-filtered)",
    )
    p_build.add_argument(
        "--max-files",
        type=int,
        default=context_index.DEFAULT_MAX_FILES,
        help=f"maximum number of files to index (default {context_index.DEFAULT_MAX_FILES})",
    )
    p_build.add_argument(
        "--max-file-bytes",
        type=int,
        default=context_index.DEFAULT_MAX_FILE_BYTES,
        help=f"maximum size per indexed file in bytes (default {context_index.DEFAULT_MAX_FILE_BYTES})",
    )
    p_build.add_argument(
        "--private-path",
        action="append",
        default=[],
        help="repo-relative confined glob excluded from public bundles via PathPolicy (repeatable)",
    )
    p_build.add_argument(
        "--sensitive-path",
        action="append",
        default=[],
        help="repo-relative confined glob excluded from non-sensitive bundles via PathPolicy (repeatable)",
    )
    p_build.add_argument(
        "--world-readable",
        action="store_true",
        help="write read-only 0444 files (requires --data-class public plus --include or path policy; default 0400)",
    )
    p_build.add_argument("--json", action="store_true", help="emit a single JSON object")

    p_verify = sub.add_parser("verify", help="verify read-only permissions, manifest SHA-256, and every blob SHA-256")
    p_verify.add_argument("--bundle", required=True, help="path to the context bundle directory")
    p_verify.add_argument("--json", action="store_true", help="emit a single JSON object")

    p_show = sub.add_parser("show", help="read a verified file or search symbols from a context bundle")
    p_show.add_argument("--bundle", required=True, help="path to the context bundle directory")
    group = p_show.add_mutually_exclusive_group(required=True)
    group.add_argument("--path", default="", help="repo-relative path of a file to read from the verified bundle")
    group.add_argument("--symbol", default="", help="case-insensitive substring to search in verified symbol outlines")
    group.add_argument("--manifest", action="store_true", help="print verified manifest metadata and file list")
    p_show.add_argument("--json", action="store_true", help="emit a single JSON object")


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    action = str(args.ci_action)
    if action == "build":
        deny_terms = stdout_dlp.load_private_terms_from_env(ctx.env)
        path_policy: PathPolicy | None = None
        if args.private_path or args.sensitive_path:
            reader = Reader("context-index")
            priv_globs = tuple(
                validate_path_glob(reader, g, f"--private-path[{i}]") for i, g in enumerate(args.private_path)
            )
            sens_globs = tuple(
                validate_path_glob(reader, g, f"--sensitive-path[{i}]") for i, g in enumerate(args.sensitive_path)
            )
            path_policy = PathPolicy(private_paths=priv_globs, sensitive_paths=sens_globs)
        report = context_index.build_bundle(
            Path(args.repo),
            Path(args.out),
            swarm_id=args.swarm_id,
            data_class=args.data_class,
            include_paths=tuple(args.include),
            path_policy=path_policy,
            issues_json=Path(args.issues_json) if args.issues_json else None,
            deny_terms=deny_terms,
            max_files=args.max_files,
            max_file_bytes=args.max_file_bytes,
            world_readable=bool(args.world_readable),
            now=ctx.now,
        )
        if args.json:
            _emit_json(ctx, report.to_dict())
        else:
            for line in report.lines():
                ctx.say(line)
        return context_index.EXIT_OK

    if action == "verify":
        vreport = context_index.verify_bundle(Path(args.bundle))
        if args.json:
            _emit_json(ctx, vreport.to_dict())
        else:
            for line in vreport.lines():
                ctx.say(line)
        return vreport.exit_code

    if action == "show":
        bundle = Path(args.bundle)
        if args.path:
            content = context_index.read_bundle_file(bundle, args.path)
            if args.json:
                _emit_json(ctx, {"path": args.path, "content": content})
            else:
                for line in content.splitlines():
                    ctx.say(line)
            return context_index.EXIT_OK
        if args.symbol:
            matches = context_index.search_bundle_symbols(bundle, args.symbol)
            if args.json:
                _emit_json(ctx, {"query": args.symbol, "matches": matches})
            else:
                for item in matches:
                    ctx.say(f"{item['path']}:{item['line']} {item['kind']} {item['name']}")
            return context_index.EXIT_OK
        if args.manifest:
            manifest = context_index.load_verified_manifest(bundle)
            if args.json:
                _emit_json(ctx, manifest)
            else:
                ctx.say(
                    f"CONTEXT-INDEX [{manifest['swarm_id']}] data_class={manifest['data_class']} "
                    f"files={manifest['file_count']} bytes={manifest['total_bytes']}"
                )
                for entry in manifest["files"]:
                    ctx.say(f"  {entry['path']} ({entry['bytes']}B, {len(entry['symbols'])} symbols)")
            return context_index.EXIT_OK

    raise ConfigError(f"unsupported context-index action: {action}")


register_local(
    LocalMode(
        "context-index",
        "per-swarm read-only SHA-256 shared context index builder and verifier",
        add_arguments,
        run,
    )
)
