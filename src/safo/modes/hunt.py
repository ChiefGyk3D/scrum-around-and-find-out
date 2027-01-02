# SPDX-License-Identifier: Apache-2.0
"""Threat-Hunt Assist Mode CLI: opt-in read-only hunts, bounded queries, copy-only preservation, and audit handoff."""

from __future__ import annotations

import argparse
import datetime as dt
import secrets
import sys
import time
from pathlib import Path

from safo import hunt_evidence, hunt_ledger, hunt_policy, hunt_session, hunt_siem
from safo.context import LocalContext
from safo.errors import EXIT_OK
from safo.hunt_session import HuntCliError
from safo.modes import LocalMode, register_local


def _add_state_dir(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--state-dir",
        default="",
        help="private owner-only hunt state directory (default: $SAFO_HUNT_STATE_DIR or ~/.local/state/safo/hunt)",
    )


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.description = __doc__
    sub = parser.add_subparsers(dest="action", required=True)

    start = sub.add_parser("start", help="start an opt-in, time-bounded, read-only threat hunt", allow_abbrev=False)
    _add_state_dir(start)
    start.add_argument("--opt-in", action="store_true", help="explicitly confirm opt-in read-only hunt authorization")
    start.add_argument(
        "--profile", default="", help="trusted operator-approved profile JSON (required non-interactively)"
    )
    start.add_argument("--hypothesis", required=True, help="testable hypothesis statement")
    start.add_argument("--expected", required=True, help="expected observation")
    start.add_argument("--scope", required=True, help="opaque scope alias")
    start.add_argument("--source", action="append", required=True, help="allowed source alias (repeatable)")
    start.add_argument("--template", action="append", default=[], help="allowed query template ID (repeatable)")
    start.add_argument("--evidence-root", action="append", default=[], help="approved evidence root (repeatable)")
    start.add_argument("--window-start", type=int, required=True, help="UTC epoch start of investigation window")
    start.add_argument("--window-end", type=int, required=True, help="UTC epoch end of investigation window")
    start.add_argument("--ttl", type=int, default=hunt_policy.DEFAULT_TTL_SECONDS, help="grant TTL in seconds")
    start.add_argument("--max-queries", type=int, default=20)
    start.add_argument("--max-hits", type=int, default=500)
    start.add_argument("--max-window-seconds", type=int, default=hunt_policy.DEFAULT_MAX_WINDOW_SECONDS)
    start.add_argument("--adapter", default="http-json-search", help="bound trusted SIEM adapter ID")
    start.add_argument("--endpoint-url", default="", help="bound operator-configured HTTPS read-only endpoint")
    start.add_argument("--credential-provider", default="", help="bound read-only credential provider name")
    start.add_argument("--secret-name", default="", help="bound read-only secret name")
    start.add_argument("--max-file-bytes", type=int, default=hunt_evidence.DEFAULT_MAX_FILE_BYTES)
    start.add_argument("--max-staging-bytes", type=int, default=hunt_evidence.DEFAULT_MAX_STAGING_BYTES)
    start.add_argument("--max-files", type=int, default=hunt_evidence.DEFAULT_MAX_FILES)
    start.add_argument("--retention-until", type=int, default=0)
    start.add_argument("--legal-hold", action="store_true")
    start.add_argument("--actor", default="operator")

    query = sub.add_parser(
        "query", help="execute a bounded read-only SIEM query under an active hunt grant", allow_abbrev=False
    )
    _add_state_dir(query)
    query.add_argument("--hunt-id", required=True)
    query.add_argument("--source", required=True)
    query.add_argument("--template", required=True)
    query.add_argument("--start-utc", type=int, required=True)
    query.add_argument("--end-utc", type=int, required=True)
    query.add_argument("--predicate", required=True)
    query.add_argument("--field", action="append", required=True)
    query.add_argument("--adapter", default="")
    query.add_argument("--max-hits", type=int, default=hunt_siem.MAX_QUERY_HITS)
    query.add_argument("--max-bytes", type=int, default=hunt_siem.MAX_QUERY_BYTES)
    query.add_argument("--max-elapsed", type=int, default=30)
    query.add_argument("--cost", type=int, default=1)
    query.add_argument("--actor", default="operator")

    preserve = sub.add_parser(
        "preserve",
        help="copy-only TOCTOU-hardened evidence preservation with SHA-256 manifest",
        allow_abbrev=False,
    )
    _add_state_dir(preserve)
    preserve.add_argument("--hunt-id", required=True)
    preserve.add_argument("--source-root", required=True)
    preserve.add_argument("--source-path", required=True)
    preserve.add_argument("--source-alias", required=True)
    preserve.add_argument("--max-file-bytes", type=int, default=None)
    preserve.add_argument("--max-staging-bytes", type=int, default=None)
    preserve.add_argument("--max-files", type=int, default=None)
    preserve.add_argument("--actor", default="operator")

    status = sub.add_parser(
        "status",
        help="verify ledger integrity and render safe hunt status and NOT COVERED gaps",
        allow_abbrev=False,
    )
    _add_state_dir(status)
    status.add_argument("--hunt-id", required=True)

    close = sub.add_parser(
        "close",
        help="revoke hunt grant, verify ledger chain, and append final shift handoff",
        allow_abbrev=False,
    )
    _add_state_dir(close)
    close.add_argument("--hunt-id", required=True)
    close.add_argument("--reason", default="hunt closed by operator")
    close.add_argument("--actor", default="operator")


def _emit(ctx: LocalContext, *lines: str) -> int:
    for line in lines:
        ctx.say(line)
    return EXIT_OK


def _authenticated_caller(profile_digest: str) -> hunt_policy.CallerContext:
    """Derive caller identity strictly from the OS process boundary and hunt client digest."""
    try:
        return hunt_session.build_caller(hunt_session.current_os_principal(), "safo-hunt-cli", profile_digest)
    except ValueError as exc:
        raise HuntCliError("invalid caller identity") from exc


def _is_human_tty(ctx: LocalContext) -> bool:
    stream = ctx.stdin if ctx.stdin is not None else sys.stdin
    try:
        return stream is not None and bool(stream.isatty())
    except (OSError, ValueError):
        return False


def _cmd_start(ctx: LocalContext, args: argparse.Namespace, state_dir: Path) -> int:
    if not args.opt_in:
        raise HuntCliError("explicit --opt-in is required to start a hunt")
    now_utc = int(ctx.now.timestamp())
    sources, templates, roots = frozenset(args.source), frozenset(args.template), frozenset(args.evidence_root)
    ep, cp, sn = args.endpoint_url.strip(), args.credential_provider.strip(), args.secret_name.strip()
    if args.profile:
        prof = hunt_session.load_operator_profile(Path(args.profile))
        ep, cp, sn = ep or prof.endpoint_url, cp or prof.credential_provider, sn or prof.secret_name
        profile_ok = (
            sources <= prof.allowed_sources
            and templates <= prof.allowed_templates
            and roots <= prof.allowed_evidence_roots
            and args.ttl <= prof.max_ttl_seconds
            and args.max_queries <= prof.max_queries
            and args.max_hits <= prof.max_hits
            and args.max_window_seconds <= prof.max_window_seconds
            and args.adapter in prof.allowed_adapters
            and ep == prof.endpoint_url
            and cp == prof.credential_provider
            and sn == prof.secret_name
        )
        if not profile_ok:
            raise HuntCliError("hunt start denied: parameters exceed operator profile")
    elif not _is_human_tty(ctx):
        raise HuntCliError("hunt start denied: non-interactive start requires a trusted --profile")
    try:
        limits = hunt_policy.BudgetLimits(
            max_queries=args.max_queries, max_query_hits=args.max_hits, max_window_seconds=args.max_window_seconds
        )
        binding = hunt_session.AdapterBinding(args.adapter, ep, cp, sn)
        quota = hunt_evidence.EvidenceQuota(args.max_file_bytes, args.max_staging_bytes, args.max_files)
        digest = hunt_session.compute_profile_digest(
            scope_alias=args.scope,
            window_start_utc=args.window_start,
            window_end_utc=args.window_end,
            sources=sources,
            templates=templates,
            evidence_roots=roots,
            max_window_seconds=args.max_window_seconds,
            limits=limits,
            adapter_binding=binding,
            evidence_quota=quota,
        )
        caller = _authenticated_caller(digest)
        scope = hunt_policy.GrantScope(
            sources, frozenset(hunt_policy.OperationKind), digest, roots, templates, args.max_window_seconds
        )
        grant = hunt_policy.HuntGrant.issue(
            caller, scope, opt_in=True, ttl_seconds=args.ttl, now=hunt_session.now_clock(now_utc)
        )
        stored = hunt_session.StoredGrant(
            grant,
            limits,
            args.scope,
            args.window_start,
            args.window_end,
            binding,
            quota,
            args.retention_until,
            bool(args.legal_hold),
        )
        opening = {
            "hypothesis_id": f"hyp-{secrets.token_hex(6)}",
            "statement": args.hypothesis,
            "expected_observation": args.expected,
            "scope_alias": args.scope,
            "window_start_utc": args.window_start,
            "window_end_utc": args.window_end,
        }
        hunt_ledger.validate_payload("hypothesis", opening)
        hunt_session.ensure_state_root(state_dir)
        hunt_policy.BudgetTracker(state_dir / "budget", limits)
        ledger = hunt_session.open_ledger(state_dir, stored)
        rec = ledger.append("hypothesis", opening, args.actor, hunt_session.new_operation_id("start"), digest, now_utc)
    except (ValueError, hunt_ledger.HuntLedgerError, hunt_evidence.EvidenceError, OSError) as exc:
        raise HuntCliError("hunt start refused: invalid parameters or sensitive content") from exc
    hunt_session.save_grant(state_dir, stored)
    return _emit(
        ctx,
        f"hunt_id={grant.session_id}",
        "status=active",
        f"scope={args.scope}",
        f"created_utc={grant.created_at}",
        f"expires_utc={grant.expires_at}",
        f"ttl_seconds={grant.expires_at - grant.created_at}",
        f"max_queries={limits.max_queries}",
        f"ledger_seq={rec['seq']}",
    )


def _cmd_query(ctx: LocalContext, args: argparse.Namespace, state_dir: Path) -> int:
    now_utc = int(ctx.now.timestamp())
    stored = hunt_session.load_grant(state_dir, args.hunt_id)
    grant, binding = stored.grant, stored.adapter_binding
    ledger, _ = hunt_session.verify_ledger_for_grant(state_dir, stored, now_utc=now_utc)
    caller = _authenticated_caller(grant.scope.profile_digest)
    if args.adapter and args.adapter != binding.adapter_id:
        raise HuntCliError("hunt query denied: adapter does not match bound grant profile")
    if args.start_utc < stored.window_start_utc or args.end_utc > stored.window_end_utc:
        raise HuntCliError("hunt query denied: outside approved investigation window")
    tracker = hunt_policy.BudgetTracker(state_dir / "budget", stored.limits)
    qreq = hunt_policy.QueryRequest(
        args.source,
        args.template,
        args.start_utc,
        args.end_utc,
        hunt_session.parse_predicates(args.predicate),
        args.max_hits,
        args.max_bytes,
        args.max_elapsed,
        args.cost,
    )
    decision, reservation = tracker.reserve(grant, caller, qreq, now=hunt_session.now_clock(now_utc))
    if not decision.allowed or reservation is None:
        raise HuntCliError(f"hunt query denied: {decision.reason_code}")

    settled = False
    try:
        try:
            start_dt = dt.datetime.fromtimestamp(args.start_utc, tz=dt.UTC)
            end_dt = dt.datetime.fromtimestamp(args.end_utc, tz=dt.UTC)
        except (OverflowError, OSError, ValueError) as exc:
            raise HuntCliError("invalid query time bounds") from exc
        try:
            siem_query = hunt_siem.SiemQuery(
                scope=args.source,
                template_id=args.template,
                start_utc=start_dt,
                end_utc=end_dt,
                predicate=args.predicate,
                fields=tuple(args.field),
                max_hits=args.max_hits,
                max_cost_units=args.cost,
                max_time_seconds=float(args.max_elapsed),
                max_bytes=args.max_bytes,
                max_window_seconds=min(grant.scope.max_window_seconds, stored.limits.max_window_seconds),
            )
            adapter = hunt_session.resolve_adapter(
                binding.adapter_id,
                {
                    "endpoint_url": binding.endpoint_url,
                    "credential_provider": binding.credential_provider,
                    "secret_name": binding.secret_name,
                    "allowed_scopes": tuple(sorted(grant.scope.source_aliases)),
                },
            )
            rem_ttl = max(0.0, float(grant.expires_at - now_utc))
            deadline = time.monotonic() + min(float(args.max_elapsed), rem_ttl)
            hunt_session.record_query_intent(
                ledger,
                stored,
                source_alias=args.source,
                template_id=args.template,
                start_utc=args.start_utc,
                end_utc=args.end_utc,
                now_utc=now_utc,
                actor=args.actor,
                max_hits=args.max_hits,
                cost_cap=args.cost,
            )
            page = adapter.query(siem_query, deadline=deadline)
        except hunt_siem.SiemError as exc:
            hunt_session.record_failed_query(
                ledger, stored, args.source, args.template, args.start_utc, args.end_utc, now_utc, args.actor
            )
            raise HuntCliError(f"hunt query failed: {exc}") from exc
        except (OSError, ValueError) as exc:
            hunt_session.record_failed_query(
                ledger, stored, args.source, args.template, args.start_utc, args.end_utc, now_utc, args.actor
            )
            raise HuntCliError("hunt query adapter error") from exc
        finished_utc = max(now_utc, int(ctx.now.timestamp()))
        post = tracker.check_in_flight(grant, reservation.reservation_id, now=hunt_session.now_clock(finished_utc))
        if not post.allowed:
            hunt_session.record_failed_query(
                ledger, stored, args.source, args.template, args.start_utc, args.end_utc, finished_utc, args.actor
            )
            raise HuntCliError(f"hunt query aborted before release: {post.reason_code}")
        actual_cost = max(1, int(page.cost_used), int(page.pages_fetched))
        try:
            tracker.settle(
                grant.session_id,
                reservation.reservation_id,
                {"hits": len(page.records), "bytes": page.bytes_received, "cost": actual_cost},
            )
            settled = True
        except hunt_policy.BudgetExceededError as exc:
            hunt_session.record_failed_query(
                ledger, stored, args.source, args.template, args.start_utc, args.end_utc, finished_utc, args.actor
            )
            raise HuntCliError("hunt query exceeded reserved budget; grant revoked") from exc
    finally:
        if not settled:
            tracker.settle(grant.session_id, reservation.reservation_id, {"hits": 0, "bytes": 0, "cost": 0})

    evidence_ref, comp, stmt, restricted_lines, seq = hunt_session.record_siem_page(
        ledger=ledger,
        stored=stored,
        source_alias=args.source,
        template_id=args.template,
        start_utc=args.start_utc,
        end_utc=args.end_utc,
        started_utc=now_utc,
        finished_utc=finished_utc,
        actor=args.actor,
        page=page,
    )
    lines = [
        f"hunt_id={grant.session_id}",
        f"source={args.source}",
        f"completeness={comp}",
        f"rows_received={len(page.records)}",
        f"restricted_findings={len(restricted_lines)}",
        f"evidence_ref={evidence_ref}",
        f"outcome={stmt}",
    ]
    if restricted_lines:
        lines.append(f"restricted_ref={evidence_ref}:{','.join(str(i) for i in restricted_lines)}")
    if comp != "COMPLETE":
        lines.append(f"not_covered_gap=source:{args.source}:incomplete:{comp}")
    lines.append(f"ledger_seq={seq}")
    release = tracker.authorize_operation(
        grant,
        caller,
        hunt_policy.OperationKind.SIEM_QUERY,
        source_alias=args.source,
        template_id=args.template,
        now=hunt_session.now_clock(max(finished_utc, int(ctx.now.timestamp()))),
    )
    if not release.allowed:
        raise HuntCliError(f"hunt query aborted before release: {release.reason_code}")
    return _emit(ctx, *lines)


def _cmd_preserve(ctx: LocalContext, args: argparse.Namespace, state_dir: Path) -> int:
    now_utc = int(ctx.now.timestamp())
    stored = hunt_session.load_grant(state_dir, args.hunt_id)
    grant, bound_q = stored.grant, stored.evidence_quota
    ledger, _ = hunt_session.verify_ledger_for_grant(state_dir, stored, now_utc=now_utc)
    caller = _authenticated_caller(grant.scope.profile_digest)
    tracker = hunt_policy.BudgetTracker(state_dir / "budget", stored.limits)
    decision = tracker.authorize_operation(
        grant,
        caller,
        hunt_policy.OperationKind.EVIDENCE_PRESERVE,
        source_alias=args.source_alias,
        evidence_root=args.source_root,
        now=hunt_session.now_clock(now_utc),
    )
    if not decision.allowed:
        raise HuntCliError(f"hunt preserve denied: {decision.reason_code}")
    req_file = bound_q.max_file_bytes if args.max_file_bytes is None else args.max_file_bytes
    req_stage = bound_q.max_staging_bytes if args.max_staging_bytes is None else args.max_staging_bytes
    req_files = bound_q.max_files if args.max_files is None else args.max_files
    if req_file > bound_q.max_file_bytes or req_stage > bound_q.max_staging_bytes or req_files > bound_q.max_files:
        raise HuntCliError("hunt preserve denied: requested quota exceeds grant ceiling")
    staging_dir = hunt_session.evidence_staging_dir(state_dir, grant.session_id)
    try:
        quota = hunt_evidence.EvidenceQuota(req_file, req_stage, req_files)
        artifact = hunt_evidence.preserve_file(
            Path(args.source_path),
            staging_dir,
            source_alias=args.source_alias,
            quota=quota,
            source_root=Path(args.source_root),
        )
        manifest = hunt_session.verify_staged_manifest(staging_dir, quota)
    except hunt_evidence.EvidenceError as exc:
        raise HuntCliError(f"hunt preserve failed: {exc}") from exc
    post = tracker.authorize_operation(
        grant,
        caller,
        hunt_policy.OperationKind.EVIDENCE_PRESERVE,
        source_alias=args.source_alias,
        evidence_root=args.source_root,
        now=hunt_session.now_clock(max(now_utc, int(ctx.now.timestamp()))),
    )
    if not post.allowed:
        raise HuntCliError(f"hunt preserve aborted before release: {post.reason_code}")
    custody = hunt_session.build_custody_payload(stored, artifact, manifest, now_utc)
    try:
        rec = ledger.append(
            "query_outcome",
            custody,
            args.actor,
            hunt_session.new_operation_id("preserve"),
            grant.scope.profile_digest,
            now_utc,
        )
    except hunt_ledger.HuntLedgerError as exc:
        raise HuntCliError("failed to record custody entry in ledger") from exc
    release = tracker.authorize_operation(
        grant,
        caller,
        hunt_policy.OperationKind.EVIDENCE_PRESERVE,
        source_alias=args.source_alias,
        evidence_root=args.source_root,
        now=hunt_session.now_clock(max(now_utc, int(ctx.now.timestamp()))),
    )
    if not release.allowed:
        raise HuntCliError(f"hunt preserve aborted before release: {release.reason_code}")
    return _emit(
        ctx,
        f"hunt_id={grant.session_id}",
        f"artifact_id={artifact.artifact_id}",
        f"source_alias={artifact.source_alias}",
        f"size_bytes={artifact.size_bytes}",
        f"sha256={artifact.sha256}",
        f"manifest_sha256={manifest.manifest_sha256}",
        f"ledger_seq={rec['seq']}",
    )


def _cmd_status(ctx: LocalContext, args: argparse.Namespace, state_dir: Path) -> int:
    now_utc = int(ctx.now.timestamp())
    stored = hunt_session.load_grant(state_dir, args.hunt_id)
    grant = stored.grant
    _, verified = hunt_session.verify_ledger_for_grant(state_dir, stored, now_utc=now_utc)
    snap = hunt_policy.BudgetTracker(state_dir / "budget", stored.limits).snapshot(grant.session_id)
    revoked = bool(grant.revoked or snap["revoked"])
    state = "revoked" if revoked else ("expired" if now_utc >= grant.expires_at else "active")
    remaining = max(0, grant.expires_at - now_utc) if state == "active" else 0
    filtered = hunt_ledger.filter_ordinary_report(verified["events"])
    gaps = hunt_session.collect_not_covered_gaps(grant, verified["events"])
    return _emit(
        ctx,
        f"hunt_id={grant.session_id}",
        f"state={state}",
        f"remaining_seconds={remaining}",
        f"queries_used={snap['queries_used']}",
        f"queries_remaining={max(0, stored.limits.max_queries - snap['queries_used'])}",
        f"hits_used={snap['hits_used']}",
        f"bytes_used={snap['bytes_used']}",
        f"ledger_entries={verified['entry_count']}",
        f"head_hash={verified['head_hash']}",
        f"ordinary_events={filtered['ordinary_count']}",
        f"restricted_findings={filtered['restricted_count']}",
        f"NOT COVERED: {', '.join(gaps) if gaps else 'none'}",
    )


def _cmd_close(ctx: LocalContext, args: argparse.Namespace, state_dir: Path) -> int:
    now_utc = int(ctx.now.timestamp())
    stored = hunt_session.load_grant(state_dir, args.hunt_id)
    grant = stored.grant
    hunt_policy.BudgetTracker(state_dir / "budget", stored.limits).revoke(grant.session_id, now_utc=now_utc)
    revoked = hunt_session.StoredGrant(
        grant.revoke(now_utc=now_utc),
        stored.limits,
        stored.scope_alias,
        stored.window_start_utc,
        stored.window_end_utc,
        stored.adapter_binding,
        stored.evidence_quota,
        stored.retention_until_utc,
        stored.legal_hold,
    )
    hunt_session.save_grant(state_dir, revoked)
    ledger, verified = hunt_session.verify_ledger_for_grant(state_dir, revoked, now_utc=now_utc)
    events = verified["events"]
    gaps = hunt_session.collect_not_covered_gaps(grant, events)
    if any(e.get("event_type") == "shift_handoff" for e in events):
        return _emit(
            ctx,
            f"hunt_id={grant.session_id}",
            "status=closed",
            "already_closed=true",
            f"head_hash={verified['head_hash']}",
            f"NOT COVERED: {', '.join(gaps) if gaps else 'none'}",
        )
    handoff = hunt_session.build_handoff_payload(events, gaps, args.reason)
    try:
        rec = ledger.append(
            "shift_handoff",
            handoff,
            args.actor,
            hunt_session.new_operation_id("close"),
            grant.scope.profile_digest,
            now_utc,
        )
    except hunt_ledger.HuntLedgerError as exc:
        raise HuntCliError("hunt revoked but final handoff failed ledger validation") from exc
    return _emit(
        ctx,
        f"hunt_id={grant.session_id}",
        "status=closed",
        "revoked=true",
        f"head_hash={rec['event_hash']}",
        f"ledger_seq={rec['seq']}",
        f"NOT COVERED: {', '.join(gaps) if gaps else 'none'}",
    )


def run(ctx: LocalContext, args: argparse.Namespace) -> int:
    state_dir = hunt_session.resolve_state_dir(args.state_dir or None, ctx.env, ctx.home)
    handler = {
        "start": _cmd_start,
        "query": _cmd_query,
        "preserve": _cmd_preserve,
        "status": _cmd_status,
        "close": _cmd_close,
    }.get(args.action)
    if handler is None:
        raise HuntCliError("unknown hunt action")
    return handler(ctx, args, state_dir)


register_local(
    LocalMode(
        "hunt", "opt-in read-only threat hunt lifecycle (start, query, preserve, status, close)", add_arguments, run
    )
)
