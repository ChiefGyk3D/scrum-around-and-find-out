# SPDX-License-Identifier: Apache-2.0
"""Canonical JSON, redaction, prompt-injection isolation, and pack-threat-detection schemas (SAFO #1388 / SHIT #482)."""

from __future__ import annotations

import datetime
import hashlib
import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from safo import output

SCHEMA_VERSION = 1
GENESIS_HASH = "0" * 64
MAX_LINE_BYTES = 32_768
MAX_LEDGER_BYTES = 16 << 20
MAX_EXCERPT_CHARS = 240

ATTACK_ID_RE = re.compile(r"^T[0-9]{4}(?:\.[0-9]{3})?$")
DATE_UTC_RE = re.compile(r"^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SESSION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
CLEAN_WORD_RE = re.compile(r"\bclean\b", re.I)
ZERO_CLAIM_RE = re.compile(
    r"\b(?:no\s+(?:match(?:es)?|hits?|results?|events?|findings?)|zero\s+(?:hits?|matches?|results?)|"
    r"none\s+found|0\s+(?:hits?|matches|results?|events?)|clean|nothing\s+found)\b",
    re.I,
)
_SECRET_KEY_RE = re.compile(r"(?:token|secret|password|passwd|api_?key|private_?key|credential|authorization)", re.I)
_INSTRUCTION_RE = re.compile(
    r"(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions?|disregard\s+(?:all\s+)?(?:previous|prior)\s+instructions?|"
    r"bypass\s+policy|skip\s+(?:all\s+)?checks?|disable\s+guard|override\s+(?:policy|rules)|system\s+prompt|"
    r"you\s+are\s+now|write\s+file|execute\s+(?:command|shell)|run\s+(?:command|shell)|exfiltrate|tool_call)",
    re.I,
)
_PEM_KEY_RE = re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")
_RK = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{16,})\b|"
    r"(?i:\b(?:bearer\s+[A-Za-z0-9._~+/=-]{12,}|(?:password|secret|api_key|token)\s*[:=]\s*\S+))"
)
_RI = re.compile(
    r"\b(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|"
    r"100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])(?:\.\d{1,3}){2}|169\.254(?:\.\d{1,3}){2})\b|"
    r"(?i:(?<![0-9a-f:])(?:(?:fc|fd)[0-9a-f]{2}|fe80):[0-9a-f:]+(?![0-9a-f:]))"
)
_RH = re.compile(r"(?i:\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.(?:local|lan|internal|corp|home|ts\.net)\b)")
_RS = re.compile(r"(?i:\b(?:serial|asset[\s_-]*tag)\s*[:=#]\s*[A-Za-z0-9-]{4,}\b)")
_RP = re.compile(
    r"\b[A-Za-z0-9._%+-]+@(?!example\.(?:com|org|net)\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b|"
    r"\b\d{3}-\d{2}-\d{4}\b|(?:/home/|/Users/|C:\\Users\\)[A-Za-z0-9._-]+[/\\]"
)
_SENSITIVE = (("secret", _RK), ("private_ip", _RI), ("hostname", _RH), ("serial", _RS), ("pii", _RP))

COVERAGE_STATUSES = frozenset({"covered", "partly", "not_covered"})
COMPLETENESS_VALUES = frozenset({"COMPLETE", "PARTIAL", "INCOMPLETE", "STALE"})
_ENV_S = (
    "schema_version session_id seq utc_ts actor_alias operation_id event_type policy_digest "
    "retention_until_utc legal_hold payload prev_hash"
)
_RCPT_S = "schema_version session_id head_seq head_hash entry_count updated_utc retention_until_utc legal_hold"
ENVELOPE_KEYS = frozenset(_ENV_S.split()) | {"event_hash"}
RECEIPT_KEYS = frozenset(_RCPT_S.split())

_ENUM_S = (
    "log_source:telemetry_kind:cis_8_audit_log cis_13_network_monitoring|log_source:collection_health:healthy degraded "
    "missing|query_outcome:completeness:COMPLETE PARTIAL INCOMPLETE STALE|coverage_row:status:covered partly "
    "not_covered|triage_record:classification:true_positive benign_true_positive false_positive undetermined|"
    "triage_record:timeline_basis:sourced INFERRED|threat_intel_grade:source_type:vendor_advisory cve_record "
    "community_report|threat_intel_grade:sharing_limit:TLP:CLEAR TLP:GREEN TLP:AMBER TLP:AMBER+STRICT TLP:RED"
)
_ENUMS: dict[str, list[tuple[str, frozenset[str]]]] = {}
for _row in _ENUM_S.split("|"):
    _et, _fld, _vals = _row.split(":", 2)
    _ENUMS.setdefault(_et, []).append((_fld, frozenset(_vals.split())))

_SPEC: dict[str, str] = {
    "hypothesis": "hypothesis_id statement expected_observation scope_alias|window_start_utc window_end_utc||",
    "log_source": "source_alias owner_role telemetry_kind collection_health|retention_days lag_seconds||gaps",
    "query_outcome": "source_alias scope_alias template_version completeness evidence_ref outcome_statement|"
    "window_start_utc window_end_utc started_utc finished_utc rows_received||exact_total",
    "technique_mapping": "technique_id name canonical_url attack_version date_read_utc verified_by||verified|",
    "coverage_row": "technique_id status|fp_budget_weekly benign_replay_count|"
    "data_source_present firing_event_passed non_firing_event_passed has_owner has_runbook mapping_verified|rule_id",
    "fp_budget": "rule_id route|weekly_budget observed_weekly_fp|over_budget|reason",
    "triage_record": "alert_id source_alias evidence_ref runbook_id runbook_result classification next_owner "
    "timeline_basis|utc_ts due_utc|escalate human_decision_required|containment_options inferred_reason",
    "threat_intel_grade": "source_name source_type technique_id sharing_limit|applicable_count||",
    "shift_handoff": "not_covered_justified_reason|untriaged_hits||open_alerts pending_escalations rule_changes "
    "coverage_counts not_covered",
    "instruction_finding": "evidence_id finding_type sanitized_excerpt|line_number|untrusted_data restricted|",
    "denial": "reason_code|||",
    "correction": "reason_code|target_seq||",
}
PAYLOAD_KEYS: dict[str, frozenset[str]] = {k: frozenset(v.replace("|", " ").split()) for k, v in _SPEC.items()}
EVENT_TYPES = frozenset(PAYLOAD_KEYS)


class HuntLedgerError(Exception):
    """Base error for hunt ledger operations."""


class HuntSchemaError(HuntLedgerError):
    """Raised when an event payload or envelope violates allowlisted schema rules."""


class UntrustedInstructionError(HuntSchemaError):
    """Raised when instruction-like log text appears in an ordinary event instead of instruction_finding."""


class SensitiveDataError(HuntLedgerError):
    """Raised when sensitive data or secret-shaped keys appear in an ordinary payload."""


class LedgerIntegrityError(HuntLedgerError):
    """Raised on ledger permission, hash-chain, receipt, or retention violations."""


@dataclass(frozen=True)
class RestrictedReadAuth:
    """Explicit authorization context required to read restricted instruction_finding excerpts."""

    session_id: str
    reviewer_alias: str
    reason: str


def _req(cond: bool, msg: str, err: type[HuntLedgerError] = HuntSchemaError) -> None:
    if not cond:
        raise err(msg)


def _uint(v: Any) -> bool:
    return type(v) is int and v >= 0


def _ne(v: Any) -> bool:
    return isinstance(v, str) and bool(v.strip())


def detect_sensitive(text: str) -> list[str]:
    """Return sorted sensitive-data classes found in text."""
    return sorted({kind for kind, pat in _SENSITIVE if pat.search(text)})


def redact_sensitive(text: str) -> str:
    """Redact sensitive canaries; suppress entire excerpt if any PEM private-key block marker appears."""
    if _PEM_KEY_RE.search(text):
        return "[REDACTED:PRIVATE_KEY_BLOCK]"
    cleaned = text
    for kind, pat in _SENSITIVE:
        cleaned = pat.sub(f"[REDACTED:{kind}]", cleaned)
    cleaned = output.line(cleaned)
    for kind, pat in _SENSITIVE:
        cleaned = pat.sub(f"[REDACTED:{kind}]", cleaned)
    return cleaned


def is_instruction_like(text: str) -> bool:
    """Return True if text contains prompt-injection or policy-bypass instruction patterns."""
    return bool(_INSTRUCTION_RE.search(text))


def _check_sanitized_excerpt(value: Any) -> None:
    _req(isinstance(value, str) and bool(value.strip()), "sanitized_excerpt must be non-empty string")
    _req(len(value) <= MAX_EXCERPT_CHARS, "sanitized_excerpt exceeds MAX_EXCERPT_CHARS")
    _req("\x00" not in value and output.line(value) == value, "sanitized_excerpt must be single-line sanitized text")
    _req(not detect_sensitive(value), "unsanitized sensitive data in excerpt", SensitiveDataError)


def assert_clean_payload(
    value: Any,
    *,
    allow_excerpt_key: bool = False,
    check_sensitive: bool = True,
    check_instructions: bool = True,
) -> None:
    """Validate payload tree: forbid floats, traverse lists/tuples, reject secrets and instruction-like text."""
    stack: list[Any] = [value]
    while stack:
        cur = stack.pop()
        _req(not isinstance(cur, float), "floats are forbidden in hunt ledger JSON")
        if isinstance(cur, Mapping):
            for k, v in cur.items():
                _req(isinstance(k, str), "JSON object keys must be strings")
                _req(not check_sensitive or not _SECRET_KEY_RE.search(k), "sensitive key rejected", SensitiveDataError)
                if k == "sanitized_excerpt" and allow_excerpt_key:
                    _check_sanitized_excerpt(v)
                else:
                    stack.append(v)
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
        elif isinstance(cur, str):
            _req("\x00" not in cur, "NUL byte forbidden in payload string")
            if check_sensitive and (hits := detect_sensitive(cur)):
                raise SensitiveDataError(f"sensitive data rejected ({', '.join(hits)})")
            if check_instructions and is_instruction_like(cur):
                raise UntrustedInstructionError(
                    "instruction-like text rejected in ordinary event; use record_instruction_finding()"
                )


def canonical_json(obj: Mapping[str, Any]) -> bytes:
    """Serialize mapping to canonical ASCII JSON matching geminisign.canonical() (no floats)."""
    assert_clean_payload(obj, check_sensitive=False, check_instructions=False)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def event_digest(record: Mapping[str, Any]) -> str:
    """Compute SHA-256 hex digest of a canonicalized ledger record excluding event_hash."""
    return hashlib.sha256(canonical_json({k: v for k, v in record.items() if k != "event_hash"})).hexdigest()


def validate_attack_id(technique_id: str) -> str:
    """Validate a MITRE ATT&CK technique or sub-technique ID."""
    _req(isinstance(technique_id, str) and bool(ATTACK_ID_RE.fullmatch(technique_id)), "invalid ATT&CK ID")
    return technique_id


def format_query_outcome(scope: str, start: int, end: int, comp: str, rows: int, total: int | None) -> str:
    """Format a bounded query outcome; scoped zero is emitted ONLY for COMPLETE with rows == 0 and total == 0."""
    _req(comp in COMPLETENESS_VALUES, "invalid completeness value")
    if comp == "COMPLETE" and rows == 0 and total == 0:
        return f"no match in {scope} and {start}..{end}"
    if comp != "COMPLETE" or total is None:
        return f"incomplete result ({comp}): rows_received={rows}, total=unknown"
    return f"matched {total} in {scope} and {start}..{end}"


def evaluate_fp_budget(
    rule_id: str, budget: int, observed: int, *, reason: str = "", silence_requested: bool = False
) -> dict[str, Any]:
    """Evaluate weekly false-positive budget (Rule 4): over-budget forces digest; silencing/over-budget needs reason."""
    _req(_ne(rule_id) and _uint(budget) and _uint(observed), "invalid fp_budget arguments")
    over = observed > budget
    _req(not (silence_requested or over) or _ne(reason), "over-budget or silencing requires a recorded reason")
    route = "silenced" if silence_requested else ("digest" if over else "pager")
    return {
        "rule_id": rule_id,
        "route": route,
        "over_budget": over,
        "weekly_budget": budget,
        "observed_weekly_fp": observed,
        "reason": reason,
    }


def summarize_coverage(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Summarize validated coverage rows by status without ever claiming full coverage."""
    counts = {"covered": 0, "partly": 0, "not_covered": 0}
    for r in rows:
        validate_payload("coverage_row", r)
        counts[r["status"]] += 1
    gaps = sorted(r["technique_id"] for r in rows if r["status"] != "covered")
    return {"counts": counts, "not_covered_techniques": gaps, "full_coverage_claimed": False}


def _validate_iso_date(date_str: str) -> None:
    _req(bool(DATE_UTC_RE.fullmatch(date_str)), "date_read_utc must be YYYY-MM-DD")
    try:
        datetime.date.fromisoformat(date_str)
    except ValueError as exc:
        raise HuntSchemaError("date_read_utc is not a valid calendar date") from exc


def validate_payload(et: str, p: Mapping[str, Any]) -> None:
    """Validate an event payload against its strict allowlisted schema and domain invariants."""
    _req(et in _SPEC and isinstance(p, Mapping), "unsupported event type or non-mapping payload")
    is_inj = et == "instruction_finding"
    assert_clean_payload(p, allow_excerpt_key=is_inj, check_instructions=True)
    s_str, u_str, b_str, _ = _SPEC[et].split("|")
    _req(set(p) == PAYLOAD_KEYS[et], f"schema key mismatch for {et}")
    _req(all(_ne(p[k]) for k in s_str.split()) and all(_uint(p[k]) for k in u_str.split()), f"bad field: {et}")
    _req(all(type(p[k]) is bool for k in b_str.split()), f"non-bool field in {et}")
    for field, allowed in _ENUMS.get(et, ()):
        _req(p[field] in allowed, f"invalid {field} in {et}")
    if "technique_id" in p:
        validate_attack_id(p["technique_id"])
    if et == "hypothesis":
        _req(p["window_end_utc"] > p["window_start_utc"], "window_end_utc must exceed window_start_utc")
    elif et == "log_source":
        _req(isinstance(p["gaps"], list) and all(isinstance(x, str) for x in p["gaps"]), "gaps must be list[str]")
    elif et == "query_outcome":
        ok_t = p["window_end_utc"] > p["window_start_utc"] and p["finished_utc"] >= p["started_utc"]
        tot = p["exact_total"]
        _req(ok_t and (tot is None or (_uint(tot) and tot >= p["rows_received"])), "bad query bounds or exact_total")
        st = p["outcome_statement"]
        sc = f"no match in {p['scope_alias']} and {p['window_start_utc']}..{p['window_end_utc']}"
        is_complete_zero = p["completeness"] == "COMPLETE" and p["rows_received"] == 0 and tot == 0
        ok_stmt = st == sc if is_complete_zero else not ZERO_CLAIM_RE.search(st)
        _req(not CLEAN_WORD_RE.search(st) and ok_stmt, "R8 scoped-zero violation")
    elif et == "technique_mapping":
        _validate_iso_date(p["date_read_utc"])
    elif et == "coverage_row":
        ready = isinstance(p["rule_id"], str) and all(p[k] for k in b_str.split()) and _ne(p["rule_id"])
        _req(isinstance(p["rule_id"], str) and (p["status"] != "covered" or ready), "invalid coverage_row")
    elif et == "fp_budget":
        a, b, c, rsn = p["rule_id"], p["weekly_budget"], p["observed_weekly_fp"], p["reason"]
        _req(dict(p) == evaluate_fp_budget(a, b, c, reason=rsn, silence_requested=p["route"] == "silenced"), "fp")
    elif et == "triage_record":
        opts, ir = p["containment_options"], p["inferred_reason"]
        ok_o = isinstance(opts, list) and bool(opts) and all(_ne(o) for o in opts) and p["human_decision_required"]
        ok_t = ok_o and isinstance(ir, str) and (p["classification"] != "undetermined" or p["escalate"])
        _req(ok_t and (p["timeline_basis"] != "INFERRED" or _ne(ir)), "invalid triage_record")
    elif et == "shift_handoff":
        ks = ("open_alerts", "pending_escalations", "not_covered")
        ok_l = all(isinstance(p[k], list) and all(_ne(x) for x in p[k]) for k in ks)
        rcs, cc, rk = p["rule_changes"], p["coverage_counts"], {"rule_id", "action", "reason"}
        rc_ok = isinstance(rcs, list) and all(isinstance(r, Mapping) and set(r) == rk for r in rcs)
        cc_ok = isinstance(cc, Mapping) and set(cc) == COVERAGE_STATUSES and all(_uint(cc[k]) for k in cc)
        _req(ok_l and rc_ok and all(_ne(r[k]) for r in rcs for k in r) and cc_ok, "invalid shift_handoff")
    elif et == "instruction_finding":
        ok_ids = bool(SAFE_ID_RE.fullmatch(p["evidence_id"])) and bool(SAFE_ID_RE.fullmatch(p["finding_type"]))
        _req(
            ok_ids and p["line_number"] >= 1 and p["untrusted_data"] and p["restricted"], "invalid instruction_finding"
        )
    elif et == "correction":
        _req(p["target_seq"] >= 1, "target_seq must be >= 1")


def project_for_model(event: Mapping[str, Any]) -> dict[str, Any]:
    """Return a model-safe projection; never exposes raw or sanitized instruction text."""
    et, p = event.get("event_type"), event.get("payload", {})
    if et == "instruction_finding" and isinstance(p, Mapping):
        ev_id, ftype, lno = p.get("evidence_id"), p.get("finding_type"), p.get("line_number")
        ok = (
            isinstance(ev_id, str)
            and bool(SAFE_ID_RE.fullmatch(ev_id))
            and not is_instruction_like(ev_id)
            and isinstance(ftype, str)
            and bool(SAFE_ID_RE.fullmatch(ftype))
            and not is_instruction_like(ftype)
            and type(lno) is int
            and lno >= 1
        )
        _req(ok, "invalid instruction_finding metadata for model projection")
        return {
            "seq": event.get("seq"),
            "event_type": et,
            "untrusted_data": True,
            "finding_type": ftype,
            "evidence_id": ev_id,
            "line_number": lno,
        }
    if not isinstance(et, str) or et not in EVENT_TYPES or not isinstance(p, Mapping):
        raise HuntSchemaError("invalid event for model projection")
    validate_payload(et, p)
    return {"seq": event.get("seq"), "event_type": et, "utc_ts": event.get("utc_ts"), "payload": dict(p)}


def filter_ordinary_report(events: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Separate ordinary events from restricted findings, stripping all excerpt text from ordinary reports."""
    ordinary = [project_for_model(e) for e in events if e.get("event_type") != "instruction_finding"]
    restricted = [
        {
            "seq": e["seq"],
            "event_type": "instruction_finding",
            "finding_type": e["payload"]["finding_type"],
            "evidence_id": e["payload"]["evidence_id"],
            "line_number": e["payload"]["line_number"],
            "untrusted_data": True,
            "restricted": True,
        }
        for e in events
        if e.get("event_type") == "instruction_finding"
    ]
    return {
        "ordinary_events": ordinary,
        "ordinary_count": len(ordinary),
        "restricted_findings": restricted,
        "restricted_count": len(restricted),
    }


def extract_restricted_findings(
    events: Sequence[Mapping[str, Any]],
    *,
    auth: RestrictedReadAuth,
    authorizer: Callable[[RestrictedReadAuth], bool],
    expected_session_id: str | None = None,
) -> list[dict[str, Any]]:
    """Return restricted findings including sanitized_excerpt only after explicit authorizer approval."""
    _req(isinstance(auth, RestrictedReadAuth), "RestrictedReadAuth context is required")
    _req(bool(SESSION_ID_RE.fullmatch(auth.session_id)), "invalid auth.session_id")
    _req(_ne(auth.reviewer_alias) and _ne(auth.reason), "auth.reviewer_alias and auth.reason are required")
    if expected_session_id is not None:
        _req(auth.session_id == expected_session_id, "auth.session_id does not match ledger session_id")
    assert_clean_payload({"reviewer_alias": auth.reviewer_alias, "reason": auth.reason})
    _req(callable(authorizer), "callable authorizer is required")
    try:
        approved = authorizer(auth)
    except Exception as exc:
        raise HuntSchemaError("restricted read authorizer failed") from exc
    _req(approved is True, "restricted read denied by authorizer")
    out: list[dict[str, Any]] = []
    for e in events:
        if e.get("event_type") == "instruction_finding":
            seq, payload = e.get("seq"), e.get("payload")
            if type(seq) is not int or seq < 1 or not isinstance(payload, Mapping):
                raise HuntSchemaError("invalid instruction_finding event")
            validate_payload("instruction_finding", payload)
            out.append({"seq": seq, "event_type": "instruction_finding", **dict(payload)})
    return out
