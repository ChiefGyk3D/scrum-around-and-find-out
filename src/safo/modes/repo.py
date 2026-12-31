# SPDX-License-Identifier: Apache-2.0
"""safo repo add|approve|recover: atomic, owner-authorized onboarding for agents.yaml and board.yaml (#1343)."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import shlex
import sys
from pathlib import Path
from typing import Any

from safo import agentsfile, askgate, gemini, geminisign, repo_add
from safo.approvalbroker import client as broker_client
from safo.context import LocalContext
from safo.errors import EXIT_OK, ConfigError
from safo.modes import LocalMode, approve, register_local


def _add_repo_params(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("repo", help="repository slug in OWNER/REPO format")
    parser.add_argument(
        "--data-class",
        required=True,
        choices=agentsfile.DATA_CLASSES,
        help="data classification boundary for agents.yaml",
    )
    parser.add_argument(
        "--stage",
        required=True,
        choices=agentsfile.STAGES,
        help="repository lifecycle stage for agents.yaml",
    )
    parser.add_argument(
        "--gate",
        default=agentsfile.DEFAULT_GATE,
        help=f"required check run name (default: {agentsfile.DEFAULT_GATE!r})",
    )
    parser.add_argument(
        "--gate-app-id",
        type=int,
        default=None,
        help="optional GitHub App ID pinning the required gate check (for example 15368 for GitHub Actions)",
    )
    parser.add_argument(
        "--area",
        default=None,
        help="optional default_area option name for board.yaml repositories",
    )
    parser.add_argument(
        "--config-dir",
        default="",
        help="directory containing agents.yaml and board.yaml (default: $XDG_CONFIG_HOME/safo or ~/.config/safo)",
    )
    parser.add_argument(
        "--agents",
        default="",
        help="explicit path to agents.yaml (overrides --config-dir and $SAFO_AGENTS)",
    )
    parser.add_argument(
        "--agents-local",
        default="",
        help="optional agents.local.yaml override path (default: $SAFO_AGENTS_LOCAL or sibling agents.local.yaml)",
    )
    parser.add_argument(
        "--board",
        dest="repo_board",
        default="",
        help="explicit path to board.yaml (overrides --config-dir and $SAFO_BOARD)",
    )
    parser.add_argument(
        "--backup-dir",
        default="",
        help="private 0700 backup directory bound into approval digest (default: <config-dir>/backups)",
    )
    parser.add_argument(
        "--allow-reclassify",
        action="store_true",
        help="explicitly permit a data_class downgrade (still requires owner confirmation or approval receipt)",
    )
    parser.add_argument(
        "--approval-state-dir",
        default="",
        help=(
            "private 0700 directory for single-use approval receipts (default: ~/.local/state/safo/repo-add-approvals)"
        ),
    )
    parser.add_argument(
        "--approval-ttl",
        type=int,
        default=repo_add.DEFAULT_APPROVAL_TTL_SECONDS,
        help=(
            f"approval TTL in seconds (1 to {repo_add.MAX_APPROVAL_TTL_SECONDS}, "
            f"default: {repo_add.DEFAULT_APPROVAL_TTL_SECONDS})"
        ),
    )
    parser.add_argument(
        "--key",
        default=None,
        help="signing hardware key file (default: scan enrolled keys)",
    )
    gui = parser.add_mutually_exclusive_group()
    gui.add_argument("--gui", action="store_true", help="force the askpass dialog")
    gui.add_argument("--no-gui", action="store_true", help="require terminal signing prompts")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = __doc__
    sub = parser.add_subparsers(dest="action", required=True)

    add_p = sub.add_parser(
        "add",
        help="atomically register OWNER/REPO in agents.yaml and board.yaml with owner authorization",
    )
    _add_repo_params(add_p)
    add_p.add_argument(
        "--dry-run",
        dest="repo_dry_run",
        action="store_true",
        help="validate both YAML files and print diff -u without modifying disk",
    )
    auth = add_p.add_mutually_exclusive_group()
    auth.add_argument(
        "--approval-token",
        default="",
        help="single-use exact-parameter hardware-key approval receipt token from `safo repo approve`",
    )
    auth.add_argument(
        "--use-broker",
        action="store_true",
        help="request live exact-parameter confirmation over the root-owned approvalbroker socket",
    )
    add_p.add_argument(
        "--issue",
        default="",
        help="optional tracking issue ref (OWNER/REPO#N) included in approvalbroker caller context",
    )
    add_p.add_argument(
        "--non-interactive",
        action="store_true",
        help="never prompt at a terminal; require --approval-token or --use-broker",
    )
    add_p.add_argument(
        "--json",
        action="store_true",
        help="emit machine-readable JSON result",
    )

    approve_p = sub.add_parser(
        "approve",
        help="sign a single-use exact-parameter hardware-key approval receipt at the owner terminal",
    )
    _add_repo_params(approve_p)
    approve_p.add_argument(
        "--json",
        action="store_true",
        help="emit machine-readable JSON receipt metadata",
    )

    recover_p = sub.add_parser(
        "recover",
        help="owner-authorized rollback of an incomplete .repo-add.txn transaction from verified 0600 backups",
    )
    recover_p.add_argument(
        "--config-dir",
        default="",
        help="directory containing agents.yaml and board.yaml (default: $XDG_CONFIG_HOME/safo or ~/.config/safo)",
    )
    recover_p.add_argument("--agents", default="", help="explicit path to agents.yaml")
    recover_p.add_argument("--board", dest="repo_board", default="", help="explicit path to board.yaml")
    recover_p.add_argument(
        "--approval-state-dir",
        default="",
        help="private 0700 directory for single-use approval receipts",
    )
    recover_p.add_argument(
        "--approval-ttl",
        type=int,
        default=repo_add.DEFAULT_APPROVAL_TTL_SECONDS,
        help=f"approval TTL in seconds (1 to {repo_add.MAX_APPROVAL_TTL_SECONDS})",
    )
    recover_p.add_argument(
        "--use-broker",
        action="store_true",
        help="request live owner confirmation over the root-owned approvalbroker socket",
    )
    recover_p.add_argument("--key", default=None, help="signing hardware key file (default: scan enrolled keys)")
    rgui = recover_p.add_mutually_exclusive_group()
    rgui.add_argument("--gui", action="store_true", help="force the askpass dialog")
    rgui.add_argument("--no-gui", action="store_true", help="require terminal signing prompts")
    recover_p.add_argument(
        "--non-interactive",
        action="store_true",
        help="never prompt at a terminal; require --use-broker",
    )
    recover_p.add_argument("--json", action="store_true", help="emit machine-readable JSON result")


def _interactive_stream(ctx: LocalContext) -> Any | None:
    if repo_add.is_agent_session(ctx.env) or askgate.env_unattended(ctx.env) is not None:
        return None
    stream = ctx.stdin if ctx.stdin is not None else sys.stdin
    try:
        if stream.isatty() and ctx.out.isatty() and approve._terminal_available():
            return stream
    except (AttributeError, OSError, ValueError):
        return None
    return None


def _sign_with_hardware_key(
    ctx: LocalContext,
    args: argparse.Namespace,
    payload: str,
    label: str,
    ttl_seconds: int,
    trust_cfg: geminisign.Trust,
) -> str:
    expiry = approve._clock() + dt.timedelta(seconds=ttl_seconds)
    env = approve._signing_environment(
        ctx.env,
        f"repo-add {label}"[:180],
        hashlib.sha256(payload.encode("ascii")).hexdigest(),
        expiry.isoformat(timespec="seconds"),
        gui=bool(args.gui),
        no_gui=bool(args.no_gui),
        tty=approve._terminal_available(),
    )
    data = payload.encode("ascii")
    try:
        if approve._explicit_key(ctx, args):
            key = approve._signing_key(ctx, args)
            public = Path(key if key.endswith(".pub") else key + ".pub")
            try:
                directory = os.open(public.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
                try:
                    blob = approve._read_pub_blob(directory, public.name)
                finally:
                    os.close(directory)
            except OSError:
                raise ConfigError("cannot read the hardware key's public handle") from None
            if not isinstance(blob, bytes) or geminisign._blob_type(blob) not in geminisign.HARDWARE_TYPES:
                raise ConfigError("an enrolled hardware key is required; nothing was written")
            signature = geminisign.sign(key, data, geminisign.MODEL_APPROVAL_NAMESPACE, env)
        else:
            candidates, skipped = approve._scan_candidates(ctx, args)
            hardware = [candidate for candidate in candidates if candidate[2].hardware]
            if not hardware:
                raise ConfigError("no enrolled hardware key available; nothing was written")
            signature = approve._sign_first(ctx, hardware, skipped, data, env, expiry)
        verified = geminisign.verify(
            trust_cfg,
            data,
            signature,
            namespace=geminisign.MODEL_APPROVAL_NAMESPACE,
            now=ctx.now,
        )
        if not verified.hardware or verified.user_present is not True:
            raise ConfigError("a verified hardware key touch is required; nothing was written")
        return signature
    except gemini.RefusedError as failure:
        raise ConfigError(f"not signed; nothing was written: {str(failure).split(';')[0]}") from None


def _authorize_inband_hardware_key(
    ctx: LocalContext,
    args: argparse.Namespace,
    plan: repo_add.RepoAddPlan,
    stream: Any,
    state_dir: Path,
    trust_cfg: geminisign.Trust,
) -> repo_add.VerifiedApproval:
    """Confirm at owner TTY AND verify a fresh enrolled hardware security key touch (no bare PTY bypass)."""
    ttl = repo_add.validate_ttl(args.approval_ttl)
    ctx.say("Proposed atomic repository registration (hardware security key touch required):")
    ctx.say(f"  repo:       {plan.action.repo}")
    ctx.say(f"  data_class: {plan.action.data_class}")
    ctx.say(f"  stage:      {plan.action.stage}")
    ctx.say(f"  gate:       {plan.action.gate}")
    if plan.action.gate_app_id is not None:
        ctx.say(f"  gate_app:   {plan.action.gate_app_id}")
    if plan.action.area is not None:
        ctx.say(f"  area:         {plan.action.area}")
    if plan.action.agents_local_path:
        ctx.say(f"  agents_local: {plan.action.agents_local_path}")
    ctx.say(f"  backup_dir:   {plan.action.backup_dir}")
    ctx.say(f"  digest:       {plan.action.digest()[:16]}")
    if plan.is_downgrade:
        ctx.say(f"WARNING: data_class downgrade requested ({plan.previous_data_class} -> {plan.action.data_class})")
    if plan.combined_diff:
        for line in plan.combined_diff.splitlines():
            ctx.say(line)
    if plan.is_downgrade:
        expected = f"downgrade {plan.action.repo}"
        ctx.say(f"Type '{expected}' to sign with your enrolled hardware security key:")
        answer = askgate.read_line_bounded(
            stream,
            env=ctx.env,
            action=f"safo repo add {plan.action.repo}",
            owner_command=f"safo repo add {plan.action.repo}",
        )
        if answer.strip() != expected:
            raise repo_add.ApprovalError("reclassification declined; nothing was written")
    else:
        ctx.say("Type y to sign with your enrolled hardware security key:")
        answer = askgate.read_line_bounded(
            stream,
            env=ctx.env,
            action=f"safo repo add {plan.action.repo}",
            owner_command=f"safo repo add {plan.action.repo}",
        )
        if answer.strip().lower() != "y":
            raise repo_add.ApprovalError("registration declined; nothing was written")

    token, payload = repo_add.build_receipt_payload(plan.action, now=ctx.now, ttl_seconds=ttl)
    label = f"{plan.action.repo} {plan.action.data_class}/{plan.action.stage}"
    signature = _sign_with_hardware_key(ctx, args, payload, label, ttl, trust_cfg)
    store = repo_add.ApprovalReceiptStore(state_dir)
    store.put_signed_receipt(payload, signature, trust_cfg=trust_cfg, now=ctx.now)
    return store.verify_and_consume_token(token, plan.action, trust_cfg=trust_cfg, now=ctx.now)


def _state_dir(ctx: LocalContext, args: argparse.Namespace) -> Path:
    if args.approval_state_dir:
        raw = str(args.approval_state_dir)
        if "\x00" in raw:
            raise ConfigError("--approval-state-dir contains a NUL byte")
        path = Path(raw).expanduser()
        if not path.is_absolute() or ".." in path.parts:
            raise ConfigError("--approval-state-dir must be an absolute path without '..'")
        return path
    return repo_add.default_approval_state_dir(ctx.env)


def _backup_dir_arg(args: argparse.Namespace) -> Path | None:
    raw = str(getattr(args, "backup_dir", "") or "")
    if not raw:
        return None
    if "\x00" in raw:
        raise ConfigError("--backup-dir contains a NUL byte")
    path = Path(raw).expanduser()
    if not path.is_absolute() or ".." in path.parts:
        raise ConfigError("--backup-dir must be an absolute path without '..'")
    return path


def _board_arg(args: argparse.Namespace) -> str:
    return str(getattr(args, "repo_board", "") or getattr(args, "board", "") or "")


def _trust_cfg() -> geminisign.Trust:
    return geminisign.Trust(repo_add.DEFAULT_SIGNERS, repo_add.DEFAULT_REVOKED, uid=0)


def _owner_command_for_args(
    args: argparse.Namespace,
    *,
    agents_path: Path,
    agents_local_path: Path,
    board_path: Path,
    backup_dir: Path | None,
    state_dir: Path,
) -> str:
    config_dir_arg = Path(args.config_dir).expanduser() if args.config_dir else None
    default_local = agents_path.parent / "agents.local.yaml"
    explicit_local = (
        agents_local_path if (getattr(args, "agents_local", "") or agents_local_path != default_local) else None
    )
    return repo_add.format_owner_command(
        repo=args.repo,
        data_class=args.data_class,
        stage=args.stage,
        gate=args.gate,
        gate_app_id=args.gate_app_id,
        area=args.area,
        config_dir=config_dir_arg,
        agents_path=agents_path if args.agents else None,
        agents_local_path=explicit_local,
        board_path=board_path if _board_arg(args) else None,
        backup_dir=backup_dir,
        approval_state_dir=state_dir if args.approval_state_dir else None,
        allow_reclassify=bool(args.allow_reclassify),
    )


def _run_add(ctx: LocalContext, args: argparse.Namespace) -> int:
    agents_path, board_path = repo_add.resolve_config_paths(
        ctx.env,
        config_dir=args.config_dir or None,
        agents_file=args.agents or None,
        board_file=_board_arg(args) or None,
    )
    agents_local_path = repo_add.resolve_agents_local_path(
        ctx.env,
        agents_path,
        agents_local_file=args.agents_local or None,
    )
    backup_dir = _backup_dir_arg(args)

    do_dry_run = bool(ctx.dry_run or args.repo_dry_run)
    if do_dry_run:
        plan = repo_add.plan_repo_add(
            agents_path,
            board_path,
            repo=args.repo,
            data_class=args.data_class,
            stage=args.stage,
            gate=args.gate,
            gate_app_id=args.gate_app_id,
            area=args.area,
            allow_reclassify=bool(args.allow_reclassify),
            backup_dir=backup_dir,
            agents_local_path=agents_local_path,
        )
        if args.json:
            ctx.say(repo_add.format_json_result(plan, dry_run=True))
            return EXIT_OK
        if not plan.changed:
            ctx.say(f"repo add: {plan.action.repo} is already registered; no changes needed")
            return EXIT_OK
        for line in plan.combined_diff.splitlines():
            ctx.say(line)
        ctx.say(
            f"repo add (dry-run): validated agents.yaml and board.yaml for {plan.action.repo} "
            f"(digest={plan.action.digest()[:16]}); nothing written"
        )
        return EXIT_OK

    state_dir = _state_dir(ctx, args)
    trust_cfg = _trust_cfg()
    copy_paste = _owner_command_for_args(
        args,
        agents_path=agents_path,
        agents_local_path=agents_local_path,
        board_path=board_path,
        backup_dir=backup_dir,
        state_dir=state_dir,
    )

    def _authorize(plan: repo_add.RepoAddPlan) -> repo_add.VerifiedApproval:
        if args.approval_token:
            store = repo_add.ApprovalReceiptStore(state_dir)
            return store.verify_and_consume_token(
                args.approval_token,
                plan.action,
                trust_cfg=trust_cfg,
                now=ctx.now,
            )
        if args.use_broker:
            return repo_add.authorize_via_broker(
                plan.action,
                state_dir=state_dir,
                now=ctx.now,
                ttl_seconds=args.approval_ttl,
                socket_path=broker_client.DEFAULT_SOCKET,
                expected_uid=0,
                issue=args.issue,
            )
        if not args.non_interactive:
            stream = _interactive_stream(ctx)
            if stream is not None:
                return _authorize_inband_hardware_key(ctx, args, plan, stream, state_dir, trust_cfg)
        marker = askgate.env_unattended(ctx.env)
        if args.non_interactive or marker is not None:
            reason = (
                "explicit --non-interactive flag" if args.non_interactive else (marker[1] if marker else "unattended")
            )
            source = "flag" if args.non_interactive else (f"env:{marker[0]}" if marker else "unattended")
            notice = askgate.HandoffNotice(
                action=f"safo repo add {args.repo}",
                owner_command=copy_paste,
                reason=reason,
                source=source,
            )
            raise repo_add.ApprovalError(
                f"owner authorization required (run at your terminal with an enrolled hardware key, "
                f"or pass --approval-token / --use-broker); {notice.format_text()}"
            )
        raise repo_add.ApprovalError(
            f"owner authorization required (run at your terminal with an enrolled hardware key, "
            f"or pass --approval-token / --use-broker): {copy_paste}"
        )

    result = repo_add.apply_repo_add(
        agents_path,
        board_path,
        repo=args.repo,
        data_class=args.data_class,
        stage=args.stage,
        gate=args.gate,
        gate_app_id=args.gate_app_id,
        area=args.area,
        allow_reclassify=bool(args.allow_reclassify),
        backup_dir=backup_dir,
        agents_local_path=agents_local_path,
        now=ctx.now,
        authorize=_authorize,
    )
    if args.json:
        ctx.say(repo_add.format_json_result(result))
        return EXIT_OK
    if not result.changed:
        ctx.say(f"repo add: {result.action.repo} is already registered; no changes needed")
        return EXIT_OK
    if result.agents_backup is not None:
        ctx.say(f"backup: {result.agents_backup}")
    if result.board_backup is not None:
        ctx.say(f"backup: {result.board_backup}")
    for line in result.diff.splitlines():
        ctx.say(line)
    method = result.approval.method if result.approval else "unknown"
    ctx.say(
        f"repo add: registered {result.action.repo} (data_class={result.action.data_class}, "
        f"stage={result.action.stage}, auth={method}); read back and verified"
    )
    return EXIT_OK


def _run_approve(ctx: LocalContext, args: argparse.Namespace) -> int:
    stream = _interactive_stream(ctx)
    if stream is None or ctx.dry_run:
        marker = askgate.env_unattended(ctx.env)
        if marker is not None and not repo_add.is_agent_session(ctx.env) and not ctx.dry_run:
            owner_name, repo_name = repo_add.validate_repo_slug(args.repo)
            validated_repo = f"{owner_name}/{repo_name}"
            validated_dc = repo_add.validate_data_class(args.data_class)
            validated_stage = repo_add.validate_stage(args.stage)
            notice = askgate.HandoffNotice(
                action=f"safo repo approve {validated_repo}",
                owner_command=(
                    f"safo repo approve {shlex.quote(validated_repo)} "
                    f"--data-class {shlex.quote(validated_dc)} --stage {shlex.quote(validated_stage)}"
                ),
                reason=marker[1],
                source=f"env:{marker[0]}",
            )
            raise repo_add.ApprovalError(notice.format_text())
        raise repo_add.ApprovalError(
            "safo repo approve requires a real owner terminal outside an agent session (and no --dry-run)"
        )
    ttl = repo_add.validate_ttl(args.approval_ttl)
    agents_path, board_path = repo_add.resolve_config_paths(
        ctx.env,
        config_dir=args.config_dir or None,
        agents_file=args.agents or None,
        board_file=_board_arg(args) or None,
    )
    agents_local_path = repo_add.resolve_agents_local_path(
        ctx.env,
        agents_path,
        agents_local_file=args.agents_local or None,
    )
    backup_dir = _backup_dir_arg(args)
    plan = repo_add.plan_repo_add(
        agents_path,
        board_path,
        repo=args.repo,
        data_class=args.data_class,
        stage=args.stage,
        gate=args.gate,
        gate_app_id=args.gate_app_id,
        area=args.area,
        allow_reclassify=bool(args.allow_reclassify),
        backup_dir=backup_dir,
        agents_local_path=agents_local_path,
    )
    if not plan.changed:
        ctx.say(f"repo approve: {plan.action.repo} is already registered; no approval needed")
        return EXIT_OK

    ctx.say("Sign a single-use exact-parameter approval receipt for:")
    ctx.say(f"  repo:       {plan.action.repo}")
    ctx.say(f"  data_class: {plan.action.data_class}")
    ctx.say(f"  stage:      {plan.action.stage}")
    ctx.say(f"  gate:       {plan.action.gate}")
    if plan.action.gate_app_id is not None:
        ctx.say(f"  gate_app:   {plan.action.gate_app_id}")
    if plan.action.area is not None:
        ctx.say(f"  area:         {plan.action.area}")
    if plan.action.agents_local_path:
        ctx.say(f"  agents_local: {plan.action.agents_local_path}")
    ctx.say(f"  backup_dir:   {plan.action.backup_dir}")
    ctx.say(f"  ttl:          {ttl}s")
    ctx.say(f"  digest:       {plan.action.digest()[:16]}")
    if plan.is_downgrade:
        ctx.say(f"WARNING: data_class downgrade requested ({plan.previous_data_class} -> {plan.action.data_class})")
    for line in plan.combined_diff.splitlines():
        ctx.say(line)
    ctx.say("Type y to sign with your enrolled hardware security key:")
    answer = askgate.read_line_bounded(
        stream,
        env=ctx.env,
        action=f"safo repo approve {plan.action.repo}",
        owner_command=f"safo repo approve {plan.action.repo}",
    )
    if answer.strip().lower() != "y":
        raise repo_add.ApprovalError("approval declined; nothing was signed")

    token, payload = repo_add.build_receipt_payload(plan.action, now=ctx.now, ttl_seconds=ttl)
    trust_cfg = _trust_cfg()
    label = f"{plan.action.repo} {plan.action.data_class}/{plan.action.stage}"
    signature = _sign_with_hardware_key(ctx, args, payload, label, ttl, trust_cfg)
    state_dir = _state_dir(ctx, args)
    store = repo_add.ApprovalReceiptStore(state_dir)
    record = store.put_signed_receipt(payload, signature, trust_cfg=trust_cfg, now=ctx.now)

    base_cmd = _owner_command_for_args(
        args,
        agents_path=agents_path,
        agents_local_path=agents_local_path,
        board_path=board_path,
        backup_dir=backup_dir,
        state_dir=state_dir,
    )
    if args.json:
        ctx.say(
            json.dumps(
                {
                    "token": token,
                    "action_digest": record.action_digest,
                    "expires_at": record.expires_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "command": f"{base_cmd} --approval-token {token}",
                },
                sort_keys=True,
                separators=(",", ":"),
            )
        )
        return EXIT_OK
    ctx.say(f"approval token: {token}")
    ctx.say(f"expires at:     {record.expires_at.strftime('%Y-%m-%dT%H:%M:%SZ')}")
    ctx.say(f"run: {base_cmd} --approval-token {token}")
    return EXIT_OK


def _run_recover(ctx: LocalContext, args: argparse.Namespace) -> int:
    """Owner-authorized recovery bound under lock to the exact pending journal and backup digests."""
    agents_path, board_path = repo_add.resolve_config_paths(
        ctx.env,
        config_dir=args.config_dir or None,
        agents_file=args.agents or None,
        board_file=_board_arg(args) or None,
    )
    ttl = repo_add.validate_ttl(args.approval_ttl)
    state_dir = _state_dir(ctx, args)
    trust_cfg = _trust_cfg()

    def _authorize_recover(recover_action: repo_add.RepoRecoverAction) -> repo_add.VerifiedApproval:
        if args.use_broker:
            return repo_add.authorize_via_broker(
                recover_action,
                state_dir=state_dir,
                now=ctx.now,
                ttl_seconds=ttl,
                socket_path=broker_client.DEFAULT_SOCKET,
                expected_uid=0,
            )
        if not args.non_interactive:
            stream = _interactive_stream(ctx)
            if stream is not None:
                ctx.say("Recover incomplete transaction from verified 0600 backups:")
                ctx.say(f"  agents:        {recover_action.agents_path}")
                ctx.say(f"  agents_backup: {recover_action.agents_backup} ({recover_action.agents_sha256[:16]})")
                ctx.say(f"  board:         {recover_action.board_path}")
                ctx.say(f"  board_backup:  {recover_action.board_backup} ({recover_action.board_sha256[:16]})")
                ctx.say(f"  journal_hash:  {recover_action.journal_sha256[:16]}")
                ctx.say(f"  digest:        {recover_action.digest()[:16]}")
                ctx.say("Type y to sign recovery with your enrolled hardware security key:")
                answer = askgate.read_line_bounded(
                    stream,
                    env=ctx.env,
                    action="safo repo recover",
                    owner_command="safo repo recover",
                )
                if answer.strip().lower() != "y":
                    raise repo_add.ApprovalError("recovery declined; nothing was modified")
                token, payload = repo_add.build_receipt_payload(recover_action, now=ctx.now, ttl_seconds=ttl)
                signature = _sign_with_hardware_key(ctx, args, payload, "repo-recover", ttl, trust_cfg)
                store = repo_add.ApprovalReceiptStore(state_dir)
                store.put_signed_receipt(payload, signature, trust_cfg=trust_cfg, now=ctx.now)
                return store.verify_and_consume_token(token, recover_action, trust_cfg=trust_cfg, now=ctx.now)
        marker = askgate.env_unattended(ctx.env)
        if args.non_interactive or marker is not None:
            reason = (
                "explicit --non-interactive flag" if args.non_interactive else (marker[1] if marker else "unattended")
            )
            source = "flag" if args.non_interactive else (f"env:{marker[0]}" if marker else "unattended")
            notice = askgate.HandoffNotice(
                action="safo repo recover",
                owner_command="safo repo recover",
                reason=reason,
                source=source,
            )
            raise repo_add.ApprovalError(
                f"owner authorization required to recover pending transaction; {notice.format_text()}"
            )
        raise repo_add.ApprovalError(
            "owner authorization required to recover pending transaction "
            "(run `safo repo recover` at your terminal with an enrolled hardware key, or pass --use-broker)"
        )

    recovered = repo_add.recover_pending_transaction(
        agents_path,
        board_path,
        authorize=_authorize_recover,
    )
    if args.json:
        ctx.say(
            json.dumps(
                {"recovered": recovered, "status": "recovered" if recovered else "clean"},
                sort_keys=True,
                separators=(",", ":"),
            )
        )
    elif recovered:
        ctx.say("repo recover: rolled back both files from verified 0600 backups and cleared crash-recovery journal")
    else:
        ctx.say("repo recover: no pending crash-recovery journal; nothing to recover")
    return EXIT_OK


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    if args.action == "approve":
        return _run_approve(ctx, args)
    if args.action == "recover":
        return _run_recover(ctx, args)
    return _run_add(ctx, args)


register_local(
    LocalMode(
        "repo",
        "atomically register a repository in agents.yaml and board.yaml with owner authorization",
        add_arguments,
        run,
    )
)
