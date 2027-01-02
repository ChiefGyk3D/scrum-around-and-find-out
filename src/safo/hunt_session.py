# SPDX-License-Identifier: Apache-2.0
"""Private grant persistence, caller binding, and adapter dispatch for Threat-Hunt Assist Mode (SAFO #1388)."""

from __future__ import annotations

import hashlib
import hmac
import math
import os
import re
import secrets
import stat
import sys
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from safo import bounded, hunt_evidence, hunt_ledger, hunt_policy, hunt_siem, trust
from safo import hunt_policy_fs as hfs
from safo.errors import EXIT_UNKNOWN, ConfigError, SafoError
from safo.hunt_siem_sanitize import Completeness, is_selective_predicate

_GRANT_SCHEMA_VERSION = 1
_GRANT_KEYS = frozenset(
    {
        "schema_version",
        "session_id",
        "scope_alias",
        "window_start_utc",
        "window_end_utc",
        "caller",
        "scope",
        "limits",
        "adapter_binding",
        "evidence_quota",
        "created_at",
        "expires_at",
        "monotonic_anchor_ms",
        "revoked",
        "revoked_at",
        "retention_until_utc",
        "legal_hold",
    }
)
_ADAPTER_BINDING_KEYS = frozenset({"adapter_id", "endpoint_url", "credential_provider", "secret_name"})
_QUOTA_KEYS = frozenset({"max_file_bytes", "max_staging_bytes", "max_files"})
_PROFILE_REQ_KEYS = frozenset(
    {
        "schema_version",
        "allowed_sources",
        "allowed_templates",
        "allowed_evidence_roots",
        "max_ttl_seconds",
        "max_queries",
        "max_hits",
        "max_window_seconds",
    }
)
_PROFILE_OPT_KEYS = frozenset({"allowed_adapters", "endpoint_url", "credential_provider", "secret_name"})
_MAX_PROFILE_BYTES = 65_536
_CLAUSE_SPLIT_RE = re.compile(r"\s+(?:AND|OR)\s+", re.IGNORECASE)
_CLAUSE_KV_RE = re.compile(
    r'^\s*\(*\s*([A-Za-z_][A-Za-z0-9_.-]{0,63})\s*(?:!=|:|=)\s*("[^"\\*?%]{1,256}"|[A-Za-z0-9_./:@+-]{1,128})\s*\)*\s*$'
)
_EXE_HASH_CACHE: dict[tuple[str, int, int, int, int], str] = {}

AdapterFactory = Callable[[Mapping[str, Any]], hunt_siem.SiemAdapter]
CredentialProvider = Callable[..., str]
CREDENTIAL_PROVIDERS: dict[str, CredentialProvider] = {}


class HuntCliError(SafoError):
    """Fail-closed CLI error carrying only static or sanitized diagnostics."""

    exit_code = EXIT_UNKNOWN


@dataclass(frozen=True)
class AdapterBinding:
    adapter_id: str = "http-json-search"
    endpoint_url: str = ""
    credential_provider: str = ""
    secret_name: str = ""


@dataclass(frozen=True)
class OperatorProfile:
    allowed_sources: frozenset[str]
    allowed_templates: frozenset[str]
    allowed_evidence_roots: frozenset[str]
    max_ttl_seconds: int
    max_queries: int
    max_hits: int
    max_window_seconds: int
    allowed_adapters: frozenset[str]
    endpoint_url: str = ""
    credential_provider: str = ""
    secret_name: str = ""


def load_operator_profile(path: Path) -> OperatorProfile:
    """Read and validate a trusted, owner-only operator hunt profile via safo.trust."""
    try:
        raw_bytes = trust.read_trusted_regular_file(path, limit=_MAX_PROFILE_BYTES)
        raw = bounded.loads(raw_bytes, limit=_MAX_PROFILE_BYTES)
    except (ConfigError, ValueError, UnicodeDecodeError) as exc:
        raise HuntCliError("invalid or untrusted operator profile") from exc
    if (
        not isinstance(raw, dict)
        or not _PROFILE_REQ_KEYS.issubset(raw)
        or not set(raw).issubset(_PROFILE_REQ_KEYS | _PROFILE_OPT_KEYS)
    ):
        raise HuntCliError("invalid or untrusted operator profile")
    if raw.get("schema_version") != _GRANT_SCHEMA_VERSION:
        raise HuntCliError("invalid or untrusted operator profile")
    try:
        srcs, tmpls, roots = raw["allowed_sources"], raw["allowed_templates"], raw["allowed_evidence_roots"]
        adapters = raw.get("allowed_adapters", ["http-json-search"])
        for seq in (srcs, tmpls, roots, adapters):
            if not isinstance(seq, list) or not all(isinstance(x, str) and x.strip() for x in seq):
                raise ValueError("bad profile list")
        if not srcs or not adapters:
            raise ValueError("empty profile allowlist")
        ttl, mq, mh, mw = raw["max_ttl_seconds"], raw["max_queries"], raw["max_hits"], raw["max_window_seconds"]
        if not all(type(n) is int and n >= 1 for n in (ttl, mq, mh, mw)):
            raise ValueError("bad profile bounds")
        if ttl > hunt_policy.HARD_MAX_TTL_SECONDS or mw > hunt_policy.HARD_MAX_WINDOW_SECONDS:
            raise ValueError("profile bounds exceed hard ceiling")
        ep = raw.get("endpoint_url", "")
        cp = raw.get("credential_provider", "")
        sn = raw.get("secret_name", "")
        if not all(isinstance(s, str) for s in (ep, cp, sn)):
            raise ValueError("bad profile adapter binding")
        return OperatorProfile(
            frozenset(srcs),
            frozenset(tmpls),
            frozenset(roots),
            ttl,
            mq,
            mh,
            mw,
            frozenset(adapters),
            ep.strip(),
            cp.strip(),
            sn.strip(),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise HuntCliError("invalid or untrusted operator profile") from exc


@dataclass(frozen=True)
class StoredGrant:
    grant: hunt_policy.HuntGrant
    limits: hunt_policy.BudgetLimits
    scope_alias: str
    window_start_utc: int
    window_end_utc: int
    adapter_binding: AdapterBinding
    evidence_quota: hunt_evidence.EvidenceQuota
    retention_until_utc: int
    legal_hold: bool


def _is_uint(val: Any) -> bool:
    return type(val) is int and val >= 0


def current_os_principal() -> str:
    """Return an opaque OS UID-bound principal token for the current process."""
    return f"uid-{os.geteuid()}"


def current_executable_digest() -> tuple[str, str]:
    """Return normalized executable path and combined SHA-256 of interpreter plus hunt client modules."""
    exe_path = str(Path(sys.executable).resolve())
    mod_paths = (Path(exe_path), Path(__file__).resolve(), Path(__file__).resolve().parent / "modes" / "hunt.py")
    stats = tuple(os.stat(p) for p in mod_paths)
    key = (exe_path, stats[0].st_dev, stats[0].st_ino, sum(s.st_size for s in stats), sum(s.st_mtime_ns for s in stats))
    if (cached := _EXE_HASH_CACHE.get(key)) is not None:
        return exe_path, cached
    hasher = hashlib.sha256()
    for path in mod_paths:
        with open(path, "rb") as fh:
            while chunk := fh.read(65_536):
                hasher.update(chunk)
    digest = hasher.hexdigest()
    _EXE_HASH_CACHE[key] = digest
    return exe_path, digest


def build_caller(principal: str, worker_type: str, profile_digest: str) -> hunt_policy.CallerContext:
    exe_path, exe_digest = current_executable_digest()
    caller = hunt_policy.CallerContext(principal, exe_path, exe_digest, worker_type, profile_digest)
    caller.validate()
    return caller


def compute_profile_digest(
    *,
    scope_alias: str,
    window_start_utc: int,
    window_end_utc: int,
    sources: frozenset[str],
    templates: frozenset[str],
    evidence_roots: frozenset[str],
    max_window_seconds: int,
    limits: hunt_policy.BudgetLimits,
    adapter_binding: AdapterBinding,
    evidence_quota: hunt_evidence.EvidenceQuota,
) -> str:
    payload = {
        "adapter_binding": {
            "adapter_id": adapter_binding.adapter_id,
            "credential_provider": adapter_binding.credential_provider,
            "endpoint_url": adapter_binding.endpoint_url,
            "secret_name": adapter_binding.secret_name,
        },
        "evidence_quota": {
            "max_file_bytes": evidence_quota.max_file_bytes,
            "max_files": evidence_quota.max_files,
            "max_staging_bytes": evidence_quota.max_staging_bytes,
        },
        "evidence_roots": sorted(evidence_roots),
        "limits": {k: getattr(limits, k) for k in sorted(limits.__dict__)},
        "max_window_seconds": max_window_seconds,
        "scope_alias": scope_alias,
        "sources": sorted(sources),
        "templates": sorted(templates),
        "window_end_utc": window_end_utc,
        "window_start_utc": window_start_utc,
    }
    return hashlib.sha256(hunt_ledger.canonical_json(payload)).hexdigest()


def ensure_state_root(state_dir: Path) -> Path:
    """Create and verify an absolute owner-only (0700) private hunt state directory."""
    if not state_dir.is_absolute() or ".." in state_dir.parts or len(state_dir.parts) < 2:
        raise HuntCliError("hunt state directory must be a normalized absolute path")
    try:
        state_dir.parent.mkdir(parents=True, exist_ok=True)
        fd, _ = hfs.open_private_dir(state_dir)
        os.close(fd)
        for name in ("budget", "grants", "ledger", "receipts", "evidence"):
            sub_fd, _ = hfs.open_private_dir(state_dir / name)
            os.close(sub_fd)
    except (OSError, ValueError) as exc:
        raise HuntCliError("hunt state directory failed owner-only verification") from exc
    return state_dir


def resolve_state_dir(explicit: str | None, env: Mapping[str, str], home: Path) -> Path:
    raw = explicit or env.get("SAFO_HUNT_STATE_DIR", "").strip()
    return Path(raw) if raw else home / ".local" / "state" / "safo" / "hunt"


def validate_session_id(session_id: str) -> str:
    if not isinstance(session_id, str) or not hunt_ledger.SESSION_ID_RE.fullmatch(session_id):
        raise HuntCliError("invalid hunt_id")
    return session_id


def save_grant(state_dir: Path, stored: StoredGrant) -> None:
    """Persist a hunt grant atomically as an owner-only 0600 JSON file."""
    g, ab, eq = stored.grant, stored.adapter_binding, stored.evidence_quota
    record: dict[str, Any] = {
        "schema_version": _GRANT_SCHEMA_VERSION,
        "session_id": g.session_id,
        "scope_alias": stored.scope_alias,
        "window_start_utc": stored.window_start_utc,
        "window_end_utc": stored.window_end_utc,
        "caller": {
            "principal": g.caller.principal,
            "executable_path": g.caller.executable_path,
            "executable_digest": g.caller.executable_digest,
            "worker_type": g.caller.worker_type,
            "profile_digest": g.caller.profile_digest,
        },
        "scope": {
            "source_aliases": sorted(g.scope.source_aliases),
            "allowed_operations": sorted(op.value for op in g.scope.allowed_operations),
            "profile_digest": g.scope.profile_digest,
            "evidence_roots": sorted(g.scope.evidence_roots),
            "allowed_templates": sorted(g.scope.allowed_templates),
            "max_window_seconds": g.scope.max_window_seconds,
        },
        "limits": {k: getattr(stored.limits, k) for k in sorted(stored.limits.__dict__)},
        "adapter_binding": {
            "adapter_id": ab.adapter_id,
            "endpoint_url": ab.endpoint_url,
            "credential_provider": ab.credential_provider,
            "secret_name": ab.secret_name,
        },
        "evidence_quota": {
            "max_file_bytes": eq.max_file_bytes,
            "max_staging_bytes": eq.max_staging_bytes,
            "max_files": eq.max_files,
        },
        "created_at": g.created_at,
        "expires_at": g.expires_at,
        "monotonic_anchor_ms": math.floor(g.monotonic_anchor * 1000.0),
        "revoked": g.revoked,
        "revoked_at": g.revoked_at,
        "retention_until_utc": stored.retention_until_utc,
        "legal_hold": stored.legal_hold,
    }
    try:
        dir_fd, _ = hfs.open_private_dir(state_dir / "grants")
        try:
            hfs.save_json_atomic(dir_fd, f"{g.session_id}.grant.json", record)
        finally:
            os.close(dir_fd)
    except (OSError, ValueError) as exc:
        raise HuntCliError("failed to persist hunt grant") from exc


def load_grant(state_dir: Path, session_id: str) -> StoredGrant:
    """Load and cryptographically verify a persisted hunt grant (fail-closed)."""
    sid = validate_session_id(session_id)
    grants_dir = state_dir / "grants"
    try:
        st = os.lstat(grants_dir)
    except OSError as exc:
        raise HuntCliError("hunt grant missing or invalid") from exc
    if not stat.S_ISDIR(st.st_mode):
        raise HuntCliError("hunt grant storage is invalid")
    try:
        dir_fd, _ = hfs.open_private_dir(grants_dir)
        try:
            raw = hfs.load_json_private(dir_fd, f"{sid}.grant.json")
        finally:
            os.close(dir_fd)
    except (OSError, ValueError) as exc:
        raise HuntCliError("failed to read hunt grant") from exc
    if not isinstance(raw, dict) or set(raw) != _GRANT_KEYS or raw.get("schema_version") != _GRANT_SCHEMA_VERSION:
        raise HuntCliError("hunt grant missing or invalid")
    if raw.get("session_id") != sid or not isinstance(raw.get("scope_alias"), str):
        raise HuntCliError("hunt grant metadata mismatch")
    try:
        c_raw, s_raw, l_raw = raw["caller"], raw["scope"], raw["limits"]
        ab_raw, eq_raw = raw["adapter_binding"], raw["evidence_quota"]
        if not all(isinstance(x, dict) for x in (c_raw, s_raw, l_raw, ab_raw, eq_raw)):
            raise ValueError("bad nested grant mapping")
        if set(ab_raw) != _ADAPTER_BINDING_KEYS or not all(isinstance(v, str) for v in ab_raw.values()):
            raise ValueError("bad adapter_binding")
        if set(eq_raw) != _QUOTA_KEYS:
            raise ValueError("bad evidence_quota")
        adapter_binding = AdapterBinding(**ab_raw)
        evidence_quota = hunt_evidence.EvidenceQuota(**eq_raw)
        limits = hunt_policy.BudgetLimits(**l_raw)
        scope = hunt_policy.GrantScope(
            source_aliases=frozenset(s_raw["source_aliases"]),
            allowed_operations=frozenset(hunt_policy.OperationKind(o) for o in s_raw["allowed_operations"]),
            profile_digest=s_raw["profile_digest"],
            evidence_roots=frozenset(s_raw["evidence_roots"]),
            allowed_templates=frozenset(s_raw["allowed_templates"]),
            max_window_seconds=s_raw["max_window_seconds"],
        )
        w_start, w_end = raw["window_start_utc"], raw["window_end_utc"]
        if not (_is_uint(w_start) and _is_uint(w_end) and w_end > w_start):
            raise ValueError("invalid investigation window")
        expected = compute_profile_digest(
            scope_alias=raw["scope_alias"],
            window_start_utc=w_start,
            window_end_utc=w_end,
            sources=scope.source_aliases,
            templates=scope.allowed_templates,
            evidence_roots=scope.evidence_roots,
            max_window_seconds=scope.max_window_seconds,
            limits=limits,
            adapter_binding=adapter_binding,
            evidence_quota=evidence_quota,
        )
        if not hmac.compare_digest(expected, scope.profile_digest):
            raise ValueError("profile digest mismatch")
        caller = hunt_policy.CallerContext(**c_raw)
        anchor_ms = raw["monotonic_anchor_ms"]
        if not _is_uint(anchor_ms) or type(raw["revoked"]) is not bool or type(raw["legal_hold"]) is not bool:
            raise ValueError("invalid grant flags")
        if not _is_uint(raw["retention_until_utc"]):
            raise ValueError("invalid retention")
        grant = hunt_policy.HuntGrant(
            sid,
            caller,
            scope,
            raw["created_at"],
            raw["expires_at"],
            anchor_ms / 1000.0,
            raw["revoked"],
            raw["revoked_at"],
        )
    except (KeyError, TypeError, ValueError, hunt_evidence.EvidenceError) as exc:
        raise HuntCliError("hunt grant validation failed") from exc
    return StoredGrant(
        grant,
        limits,
        raw["scope_alias"],
        w_start,
        w_end,
        adapter_binding,
        evidence_quota,
        raw["retention_until_utc"],
        raw["legal_hold"],
    )


def parse_predicates(predicate: str) -> dict[str, str]:
    """Parse a selective predicate string into a field->value map for hunt_policy validation."""
    if not isinstance(predicate, str) or not is_selective_predicate(predicate):
        return {}
    out: dict[str, str] = {}
    for clause in _CLAUSE_SPLIT_RE.split(predicate.strip()):
        match = _CLAUSE_KV_RE.fullmatch(clause)
        if match is None:
            return {}
        key, raw_val = match.group(1), match.group(2)
        out[key] = raw_val[1:-1] if raw_val.startswith('"') else raw_val
    return out


def collect_record_strings(value: Any) -> list[str]:
    """Extract all string leaf values from a sanitized SIEM record without mutating it."""
    found: list[str] = []
    stack: list[Any] = [value]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            found.append(cur)
        elif isinstance(cur, Mapping):
            stack.extend(cur.values())
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
    return found


def map_completeness(comp: Completeness) -> str:
    """Map hunt_siem.Completeness to hunt_ledger_schema.COMPLETENESS_VALUES."""
    if comp is Completeness.COMPLETE:
        return "COMPLETE"
    return "PARTIAL" if comp is Completeness.PARTIAL else "INCOMPLETE"


def collect_not_covered_gaps(grant: hunt_policy.HuntGrant, events: list[dict[str, Any]]) -> list[str]:
    """Compute explicit NOT COVERED gaps from ledger history and declared hunt scope."""
    gaps: list[str] = []
    completed: set[str] = set()
    latest_outcome: dict[str, str] = {}
    for ev in events:
        et, p = ev.get("event_type"), ev.get("payload", {})
        if et == "query_outcome" and isinstance(p, Mapping):
            if p.get("template_version") == "evidence-preserve-v1":
                continue
            src, comp, ref = (
                str(p.get("source_alias", "")),
                str(p.get("completeness", "")),
                str(p.get("evidence_ref", "")),
            )
            latest_outcome[src] = comp
            if comp == "COMPLETE":
                completed.add(src)
            elif not ref.startswith("intent-"):
                gaps.append(f"source:{src}:incomplete:{comp}")
        elif et == "coverage_row" and isinstance(p, Mapping) and p.get("status") != "covered":
            gaps.append(f"technique:{p.get('technique_id')}:{p.get('status')}")
        elif et == "log_source" and isinstance(p, Mapping):
            for gap in p.get("gaps", ()):
                if isinstance(gap, str) and gap.strip():
                    gaps.append(f"log_source:{p.get('source_alias')}:{gap}")
    for src, comp in sorted(latest_outcome.items()):
        if comp != "COMPLETE":
            gaps.append(f"source:{src}:incomplete:{comp}")
    for src in sorted(grant.scope.source_aliases):
        if src not in completed:
            gaps.append(f"source:{src}:unqueried")
    return sorted(dict.fromkeys(gaps))


def open_ledger(state_dir: Path, stored: StoredGrant) -> hunt_ledger.HuntLedger:
    return hunt_ledger.HuntLedger(
        state_dir / "ledger",
        stored.grant.session_id,
        receipt_dir=state_dir / "receipts",
        retention_until_utc=stored.retention_until_utc,
        legal_hold=stored.legal_hold,
    )


def verify_ledger_for_grant(
    state_dir: Path, stored: StoredGrant, *, now_utc: int
) -> tuple[hunt_ledger.HuntLedger, dict[str, Any]]:
    """Verify ledger hash chain, independent receipt, and genesis policy digest binding."""
    try:
        ledger = open_ledger(state_dir, stored)
        verified = ledger.verify(now_utc=now_utc)
    except hunt_ledger.HuntLedgerError as exc:
        raise HuntCliError("hunt ledger integrity check failed") from exc
    events = verified["events"]
    if not events:
        raise HuntCliError("hunt ledger is empty")
    if not hmac.compare_digest(str(events[0].get("policy_digest", "")), stored.grant.scope.profile_digest):
        raise HuntCliError("hunt grant policy digest does not match ledger")
    return ledger, verified


def _build_http_json_adapter(params: Mapping[str, Any]) -> hunt_siem.SiemAdapter:
    endpoint_url = str(params.get("endpoint_url", "")).strip()
    cred_name = str(params.get("credential_provider", "")).strip()
    secret_name = str(params.get("secret_name", "")).strip()
    allowed_scopes = tuple(params.get("allowed_scopes", ()))
    if not endpoint_url or not cred_name or not secret_name:
        raise HuntCliError("SIEM adapter requires configured endpoint_url, credential_provider, and secret_name")
    provider = CREDENTIAL_PROVIDERS.get(cred_name)
    if provider is None:
        raise HuntCliError("credential provider is not configured")
    caps = hunt_siem.AdapterCapabilities("http-json-search", "1.0.0", True, True, True)
    cfg = hunt_siem.SiemConfig(endpoint_url, caps, cred_name, secret_name, allowed_scopes)
    return hunt_siem.HttpJsonSearchAdapter(cfg, provider)


ADAPTER_REGISTRY: dict[str, AdapterFactory] = {"http-json-search": _build_http_json_adapter}


def resolve_adapter(adapter_id: str, params: Mapping[str, Any]) -> hunt_siem.SiemAdapter:
    """Resolve a reviewed SIEM adapter from the static registry (fail-closed)."""
    factory = ADAPTER_REGISTRY.get(adapter_id)
    if factory is None:
        raise HuntCliError("unknown or unapproved SIEM adapter")
    try:
        adapter = factory(params)
        hunt_siem.verify_adapter_version(adapter.capabilities, params.get("approved_versions"))
        hunt_siem.require_full_limit_capabilities(adapter.capabilities)
        return adapter
    except hunt_siem.SiemError as exc:
        raise HuntCliError(f"SIEM adapter refused: {exc}") from exc


def now_clock(utc_dt_ts: int) -> tuple[int, float]:
    return utc_dt_ts, time.monotonic()


def new_operation_id(prefix: str) -> str:
    return f"{prefix}-{secrets.token_hex(8)}"


def evidence_staging_dir(state_dir: Path, session_id: str) -> Path:
    return state_dir / "evidence" / validate_session_id(session_id)


def verify_staged_manifest(staging_dir: Path, quota: hunt_evidence.EvidenceQuota) -> hunt_evidence.EvidenceManifest:
    return hunt_evidence.verify_manifest(
        staging_dir, max_files=quota.max_files, max_total_bytes=quota.max_staging_bytes
    )


def record_siem_page(
    *,
    ledger: hunt_ledger.HuntLedger,
    stored: StoredGrant,
    source_alias: str,
    template_id: str,
    start_utc: int,
    end_utc: int,
    started_utc: int,
    finished_utc: int,
    actor: str,
    page: hunt_siem.SiemPage,
) -> tuple[str, str, str, list[int], int]:
    """Quarantine R1 prompt injections, append query_outcome, and return safe summary fields."""
    grant = stored.grant
    evidence_ref, op_id = f"siem-{secrets.token_hex(8)}", new_operation_id("query")
    restricted_lines: list[int] = []
    try:
        for idx, rec in enumerate(page.records, start=1):
            for text in collect_record_strings(rec.fields):
                if hunt_ledger.is_instruction_like(text):
                    ledger.record_instruction_finding(
                        evidence_id=evidence_ref,
                        line_number=idx,
                        finding_type="prompt_injection",
                        raw_line=text,
                        actor_alias=actor,
                        operation_id=f"{op_id}-r{idx}",
                        policy_digest=grant.scope.profile_digest,
                        utc_ts=finished_utc,
                    )
                    restricted_lines.append(idx)
                    break
        comp = map_completeness(page.completeness)
        exact_total = page.total_hits if comp == "COMPLETE" else None
        stmt = hunt_ledger.format_query_outcome(
            stored.scope_alias, start_utc, end_utc, comp, len(page.records), exact_total
        )
        outcome: dict[str, Any] = {
            "source_alias": source_alias,
            "scope_alias": stored.scope_alias,
            "template_version": template_id,
            "completeness": comp,
            "evidence_ref": evidence_ref,
            "outcome_statement": stmt,
            "window_start_utc": start_utc,
            "window_end_utc": end_utc,
            "started_utc": started_utc,
            "finished_utc": finished_utc,
            "rows_received": len(page.records),
            "exact_total": exact_total,
        }
        ledger_rec = ledger.append("query_outcome", outcome, actor, op_id, grant.scope.profile_digest, finished_utc)
    except hunt_ledger.HuntLedgerError as exc:
        raise HuntCliError("failed to record query outcome in ledger") from exc
    return evidence_ref, comp, stmt, restricted_lines, int(ledger_rec["seq"])


def record_query_intent(
    ledger: hunt_ledger.HuntLedger,
    stored: StoredGrant,
    *,
    source_alias: str,
    template_id: str,
    start_utc: int,
    end_utc: int,
    now_utc: int,
    actor: str,
    max_hits: int,
    cost_cap: int,
) -> str:
    """Write a durable write-ahead query-intent audit record before contacting the SIEM adapter."""
    op_id = new_operation_id("qintent")
    intent: dict[str, Any] = {
        "source_alias": source_alias,
        "scope_alias": stored.scope_alias,
        "template_version": template_id,
        "completeness": "INCOMPLETE",
        "evidence_ref": f"intent-{op_id}",
        "outcome_statement": f"query intent dispatched: hits_cap={max_hits} cost_cap={cost_cap}",
        "window_start_utc": start_utc,
        "window_end_utc": end_utc,
        "started_utc": now_utc,
        "finished_utc": now_utc,
        "rows_received": 0,
        "exact_total": None,
    }
    try:
        ledger.append("query_outcome", intent, actor, op_id, stored.grant.scope.profile_digest, now_utc)
    except hunt_ledger.HuntLedgerError as exc:
        raise HuntCliError("failed to record pre-dispatch query intent in ledger") from exc
    return op_id


def record_failed_query(
    ledger: hunt_ledger.HuntLedger,
    stored: StoredGrant,
    source_alias: str,
    template_id: str,
    start_utc: int,
    end_utc: int,
    now_utc: int,
    actor: str,
) -> None:
    """Best-effort immutable INCOMPLETE audit entry when a dispatched SIEM query fails."""
    stmt = hunt_ledger.format_query_outcome(stored.scope_alias, start_utc, end_utc, "INCOMPLETE", 0, None)
    outcome: dict[str, Any] = {
        "source_alias": source_alias,
        "scope_alias": stored.scope_alias,
        "template_version": template_id,
        "completeness": "INCOMPLETE",
        "evidence_ref": f"siem-err-{secrets.token_hex(6)}",
        "outcome_statement": stmt,
        "window_start_utc": start_utc,
        "window_end_utc": end_utc,
        "started_utc": now_utc,
        "finished_utc": now_utc,
        "rows_received": 0,
        "exact_total": None,
    }
    try:
        ledger.append(
            "query_outcome", outcome, actor, new_operation_id("qfail"), stored.grant.scope.profile_digest, now_utc
        )
    except hunt_ledger.HuntLedgerError as exc:
        raise HuntCliError("failed to record incomplete query outcome in ledger") from exc


def build_custody_payload(
    stored: StoredGrant,
    artifact: hunt_evidence.PreservedArtifact,
    manifest: hunt_evidence.EvidenceManifest,
    now_utc: int,
) -> dict[str, Any]:
    return {
        "source_alias": artifact.source_alias,
        "scope_alias": stored.scope_alias,
        "template_version": "evidence-preserve-v1",
        "completeness": "COMPLETE",
        "evidence_ref": f"artifact-{artifact.artifact_id}",
        "outcome_statement": (
            f"preserved artifact {artifact.artifact_id} bytes={artifact.size_bytes} "
            f"manifest_sha256={manifest.manifest_sha256}"
        ),
        "window_start_utc": stored.grant.created_at,
        "window_end_utc": stored.grant.expires_at,
        "started_utc": now_utc,
        "finished_utc": now_utc,
        "rows_received": 1,
        "exact_total": 1,
    }


def build_handoff_payload(events: list[dict[str, Any]], gaps: list[str], reason: str) -> dict[str, Any]:
    cov_counts = hunt_ledger.summarize_coverage(
        [e["payload"] for e in events if e.get("event_type") == "coverage_row"]
    )["counts"]
    untriaged = sum(
        int(e["payload"].get("rows_received", 0))
        for e in events
        if e.get("event_type") == "query_outcome" and e["payload"].get("template_version") != "evidence-preserve-v1"
    )
    return {
        "not_covered_justified_reason": reason,
        "untriaged_hits": untriaged,
        "open_alerts": [],
        "pending_escalations": [],
        "rule_changes": [],
        "coverage_counts": cov_counts,
        "not_covered": gaps,
    }
