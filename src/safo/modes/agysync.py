# SPDX-License-Identifier: Apache-2.0
"""agy-sync: sync Antigravity CLI work-directory allowlist entries for tracked repositories.

Default `--dry-run` and `--apply` output prints only the added allowlist entries (`+ write_file(...)`)
with zero surrounding JSON context so neighboring keys or secrets in settings.json cannot leak.

Concurrency note: `file_lock` + `before_replace` protects against concurrent `safo` writers and
detects mid-flight external edits (via stat identity and SHA-256 content hash) immediately before
`os.replace`; non-cooperating external editors writing during the atomic replace window remain
outside `safo`'s advisory lock.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from safo import agysync
from safo.context import LocalContext
from safo.errors import EXIT_DRIFT, EXIT_OK, ConfigError
from safo.localfiles import add_agents_arguments, agents_path, load_agents_for
from safo.modes import LocalMode, register_local
from safo.schema import load_board


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = __doc__
    add_agents_arguments(parser)
    parser.add_argument(
        "--board",
        dest="sync_board",
        default="",
        help="optional board.yaml whose repositories are also included",
    )
    parser.add_argument(
        "--repo",
        action="append",
        default=[],
        help="additional repository name to include (e.g. my-repo; repeatable)",
    )
    parser.add_argument(
        "--settings",
        default="",
        help="Antigravity CLI settings.json path (default: ~/.gemini/antigravity-cli/settings.json)",
    )
    parser.add_argument(
        "--home",
        dest="home_dir",
        default="",
        help="home directory used to derive work-dir paths (default: $HOME)",
    )
    parser.add_argument(
        "--work-root",
        default="",
        help="override work-dir parent root (default: <home>/.local/share)",
    )
    parser.add_argument(
        "--backup-dir",
        default="",
        help="backup directory for --apply (default: <home>/.local/share/safo-dev/backups)",
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--check",
        action="store_true",
        help="read-only check (default); exits 0 if synced, 1 if drift",
    )
    mode_group.add_argument(
        "--dry-run",
        dest="sync_dry_run",
        action="store_true",
        help="print added allowlist entries without modifying the settings file",
    )
    mode_group.add_argument(
        "--apply",
        action="store_true",
        help=(
            "create 0600 backup, verify deny/ask invariants, and atomically update settings.json "
            "(serializes concurrent safo writers)"
        ),
    )


def _gather_repos(ctx: LocalContext, args: argparse.Namespace) -> tuple[str, ...]:
    tracking: list[str] = []
    board_repos: list[str] = []
    board_path = getattr(args, "sync_board", "") or getattr(args, "board", None) or ""
    explicit_agents = bool(args.agents or args.agents_local or ctx.env.get("SAFO_AGENTS"))
    has_other_sources = bool(board_path or args.repo)
    default_agents = agents_path(ctx, args)
    if explicit_agents or default_agents.exists() or not has_other_sources:
        doc = load_agents_for(ctx, args)
        tracking.extend(doc.hooks.tracking_repos)
    if board_path:
        board = load_board(board_path)
        board_repos.extend(r.name for r in board.repositories)
    repos = agysync.collect_repos(
        tracking_repos=tracking,
        board_repos=board_repos,
        extra_repos=args.repo,
    )
    if not repos:
        raise ConfigError("no tracked repositories found (configure hooks.tracking_repos, --board, or --repo)")
    return repos


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    home = Path(args.home_dir) if args.home_dir else ctx.home
    work_root = Path(args.work_root) if args.work_root else None
    settings_path = Path(args.settings) if args.settings else agysync.default_settings_path(home)
    backup_dir = Path(args.backup_dir) if args.backup_dir else None

    repos = _gather_repos(ctx, args)
    do_apply = bool(args.apply) and not ctx.dry_run
    do_dry_run = bool(args.sync_dry_run) or (bool(args.apply) and ctx.dry_run)

    if do_apply:
        result = agysync.apply_sync(
            settings_path,
            repos,
            home,
            work_root=work_root,
            backup_dir=backup_dir,
            now=ctx.now,
        )
        if not result.changed:
            ctx.say(f"agy-sync: already synced ({len(repos)} tracked repos); nothing changed")
            return EXIT_OK
        ctx.say(f"agy-sync: backup written to {result.backup_path}")
        for line in result.diff.splitlines():
            ctx.say(line)
        ctx.say(f"agy-sync: added {len(result.added)} allowlist entries to {settings_path}")
        return EXIT_OK

    plan = agysync.plan_sync(settings_path, repos, home, work_root=work_root)
    if do_dry_run:
        if not plan.missing_entries:
            ctx.say(f"agy-sync: already synced ({len(repos)} tracked repos); no changes needed")
            return EXIT_OK
        for line in plan.diff.splitlines():
            ctx.say(line)
        return EXIT_OK

    if not plan.missing_entries:
        ctx.say(f"agy-sync: synced ({len(repos)} tracked repos)")
        return EXIT_OK
    ctx.say(f"agy-sync: drift detected ({len(plan.missing_entries)} missing entries):")
    for entry in plan.missing_entries:
        ctx.say(f"  missing: {entry}")
    ctx.say("run 'safo agy-sync --apply' to update the allowlist with a 0600 backup.")
    return EXIT_DRIFT


register_local(
    LocalMode(
        "agy-sync",
        "sync Antigravity CLI work-directory allowlist entries for tracked repositories",
        add_arguments,
        run,
    )
)
