# SPDX-License-Identifier: Apache-2.0
"""Portable hash-chained hunt ledger and pack-threat-detection schemas (SAFO #1388 / SHIT #482)."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import stat
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from safo import bounded, output

SCHEMA_VERSION, GENESIS_HASH, MAX_LINE_BYTES, MAX_LEDGER_BYTES, MAX_EXCERPT_CHARS = 1, "0" * 64, 32_768, 16 << 20, 240
_MODE_FILE, _MODE_DIR = stat.S_IRUSR | stat.S_IWUSR, stat.S_IRWXU
ATTACK_ID_RE, CLEAN_WORD_RE = re.compile(r"^T[0-9]{4}(?:\.[0-9]{3})?$"), re.compile(r"\bclean\b", re.I)
DATE_UTC_RE = re.compile(r"^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])$")
HEX64_RE, SESSION_ID_RE = re.compile(r"^[0-9a-f]{64}$"), re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")
_SECRET_KEY_RE = re.compile(r"(?:token|secret|password|passwd|api_?key|private_?key|credential|authorization)", re.I)
_INSTRUCTION_RE = re.compile(
    r"(?:ignore\s+(?:all\s+)?previous|bypass\s+policy|skip\s+(?:all\s+)?checks?|disable\s+guard|"
    r"override\s+(?:policy|rules)|system\s+prompt|write\s+file|execute\s+command|run\s+shell|exfiltrate|tool_call)",
    re.I,
)
_RK = re.compile(
    r"-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----|\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{16,})\b|"
    r"(?i:\b(?:bearer\s+[A-Za-z0-9._~+/=-]{12,}|(?:password|secret|api_key|token)\s*[:=]\s*\S+))"
)
_RI = re.compile(
    r"\b(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|"
    r"100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])(?:\.\d{1,3}){2}|169\.254(?:\.\d{1,3}){2})\b|"
    r"(?i:\b(?:(?:fc|fd)[0-9a-f]{2}|fe80):[0-9a-f:]+\b)"
)
_RH = re.compile(r"(?i)\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.(?:local|lan|internal|corp|home|ts\.net)\b")
_RS = re.compile(r"(?i)\b(?:serial|asset[\s_-]*tag)\s*[:=#]\s*[A-Za-z0-9-]{4,}\b")
_RP = re.compile(
    r"\b[A-Za-z0-9._%+-]+@(?!example\.(?:com|org|net)\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b|"
    r"\b\d{3}-\d{2}-\d{4}\b|(?:/home/|/Users/|C:\\Users\\)[A-Za-z0-9._-]+[/\\]"
)
_SENSITIVE = (("secret", _RK), ("private_ip", _RI), ("hostname", _RH), ("serial", _RS), ("pii", _RP))
COVERAGE_STATUSES = frozenset({"covered", "partly", "not_covered"})
COMPLETENESS_VALUES = frozenset({"COMPLETE", "PARTIAL", "INCOMPLETE", "STALE"})
_ENV_S = "schema_version session_id seq utc_ts actor_alias operation_id event_type policy_digest payload prev_hash"
_RCPT_S = "schema_version session_id head_seq head_hash entry_count updated_utc retention_until_utc legal_hold"
ENVELOPE_KEYS, RECEIPT_KEYS = frozenset(_ENV_S.split()) | {"event_hash"}, frozenset(_RCPT_S.split())
_ENUM_S = (
    "log_source:telemetry_kind:cis_8_audit_log cis_13_network_monitoring|log_source:collection_health:healthy degraded "
    "missing|query_outcome:completeness:COMPLETE PARTIAL INCOMPLETE STALE|coverage_row:status:covered partly "
    "not_covered|triage_record:classification:true_positive benign_true_positive false_positive undetermined|"
    "triage_record:timeline_basis:sourced INFERRED|threat_intel_grade:source_type:vendor_advisory cve_record "
    "community_report|threat_intel_grade:sharing_limit:TLP:CLEAR TLP:GREEN TLP:AMBER TLP:AMBER+STRICT TLP:RED"
)
_ENUMS: dict[str, list[tuple[str, frozenset[str]]]] = {}
for _r in _ENUM_S.split("|"):
    _et, _fld, _vals = _r.split(":", 2)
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
    "shift_handoff": "|untriaged_hits||open_alerts pending_escalations rule_changes coverage_counts "
    "not_covered not_covered_justified_reason",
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


class SensitiveDataError(HuntLedgerError):
    """Raised when sensitive data or secret-shaped keys appear in an ordinary payload."""


class LedgerIntegrityError(HuntLedgerError):
    """Raised on ledger permission, hash-chain, receipt, or retention violations."""


def _req(cond: bool, msg: str, err: type[HuntLedgerError] = HuntSchemaError) -> None:
    if not cond:
        raise err(msg)


def _uint(v: Any) -> bool:
    return type(v) is int and v >= 0


def _ne(v: Any) -> bool:
    return isinstance(v, str) and bool(v.strip())


def detect_sensitive(text: str) -> list[str]:
    return sorted({kind for kind, pat in _SENSITIVE if pat.search(text)})


def redact_sensitive(text: str) -> str:
    cleaned = output.line(text)
    for kind, pat in _SENSITIVE:
        cleaned = pat.sub(f"[REDACTED:{kind}]", cleaned)
    return cleaned


def is_instruction_like(text: str) -> bool:
    return bool(_INSTRUCTION_RE.search(text))


def assert_clean_payload(value: Any, *, allow_excerpt_key: bool = False, check_sensitive: bool = True) -> None:
    stack: list[Any] = [value]
    while stack:
        cur = stack.pop()
        _req(not isinstance(cur, float), "floats are forbidden in hunt ledger JSON")
        if isinstance(cur, Mapping):
            for k, v in cur.items():
                _req(isinstance(k, str), "JSON object keys must be strings")
                _req(not check_sensitive or not _SECRET_KEY_RE.search(k), f"secret key: {k}", SensitiveDataError)
                if k == "sanitized_excerpt" and allow_excerpt_key:
                    _req(isinstance(v, str) and not detect_sensitive(v), "unsanitized excerpt", SensitiveDataError)
                else:
                    stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)
        elif check_sensitive and isinstance(cur, str):
            _req("\0" not in cur, "NUL byte forbidden in payload string")
            _req(not (h := detect_sensitive(cur)), f"sensitive data rejected ({', '.join(h)})", SensitiveDataError)


def canonical_json(obj: Mapping[str, Any]) -> bytes:
    """Serialize mapping to canonical ASCII JSON matching geminisign.canonical() (no floats)."""
    assert_clean_payload(obj, check_sensitive=False)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def event_digest(record: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_json({k: v for k, v in record.items() if k != "event_hash"})).hexdigest()


def validate_attack_id(technique_id: str) -> str:
    _req(isinstance(technique_id, str) and bool(ATTACK_ID_RE.fullmatch(technique_id)), "invalid ATT&CK ID")
    return technique_id


def format_query_outcome(scope: str, start: int, end: int, comp: str, rows: int, total: int | None) -> str:
    _req(comp in COMPLETENESS_VALUES, "invalid completeness value")
    if comp == "COMPLETE" and rows == 0 and total == 0:
        return f"no match in {scope} and {start}..{end}"
    msg = f"incomplete result ({comp}): rows_received={rows}, total=unknown"
    return msg if comp != "COMPLETE" or total is None else f"matched {total} in {scope} and {start}..{end}"


def evaluate_fp_budget(
    rule_id: str, budget: int, observed: int, *, reason: str = "", silence_requested: bool = False
) -> dict[str, Any]:
    _req(_ne(rule_id) and _uint(budget) and _uint(observed), "invalid fp_budget arguments")
    over = observed > budget
    _req(not (silence_requested or over) or _ne(reason), "over-budget or silencing requires a recorded reason")
    route = "silenced" if silence_requested else ("digest" if over else "pager")
    d: dict[str, Any] = {"rule_id": rule_id, "route": route, "over_budget": over, "weekly_budget": budget}
    return d | {"observed_weekly_fp": observed, "reason": reason}


def summarize_coverage(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    counts = {"covered": 0, "partly": 0, "not_covered": 0}
    for r in rows:
        validate_payload("coverage_row", r)
        counts[r["status"]] += 1
    gaps = sorted(r["technique_id"] for r in rows if r["status"] != "covered")
    return {"counts": counts, "not_covered_techniques": gaps, "full_coverage_claimed": False}


def validate_payload(et: str, p: Mapping[str, Any]) -> None:
    _req(et in _SPEC and isinstance(p, Mapping), "unsupported event type or non-mapping payload")
    assert_clean_payload(p, allow_excerpt_key=(et == "instruction_finding"))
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
        _req(ok_t and (p["exact_total"] is None or _uint(p["exact_total"])), "bad query bounds/total")
        st = p["outcome_statement"]
        sc = f"no match in {p['scope_alias']} and {p['window_start_utc']}..{p['window_end_utc']}"
        ok_z = p["completeness"] == "COMPLETE" and p["rows_received"] == 0 and p["exact_total"] == 0 and st == sc
        _req(not CLEAN_WORD_RE.search(st) and (not st.lower().startswith("no match") or ok_z), "R8 violation")
    elif et == "technique_mapping":
        _req(bool(DATE_UTC_RE.fullmatch(p["date_read_utc"])), "date_read_utc must be YYYY-MM-DD")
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
        _req(ok_t and (p["timeline_basis"] != "INFERRED" or _ne(ir)), "invalid triage")
    elif et == "shift_handoff":
        ks, jrsn = ("open_alerts", "pending_escalations", "not_covered"), p["not_covered_justified_reason"]
        ok_l = isinstance(jrsn, str) and all(
            isinstance(p[k], list) and all(isinstance(x, str) for x in p[k]) for k in ks
        )
        rcs, cc, rk = p["rule_changes"], p["coverage_counts"], {"rule_id", "action", "reason"}
        rc_ok = isinstance(rcs, list) and all(isinstance(r, Mapping) and set(r) == rk for r in rcs)
        cc_ok = isinstance(cc, Mapping) and set(cc) == COVERAGE_STATUSES and all(_uint(cc[k]) for k in cc)
        ok_h = ok_l and rc_ok and all(_ne(r[k]) for r in rcs for k in r) and cc_ok
        _req(ok_h and (bool(p["not_covered"]) or _ne(jrsn)), "invalid shift_handoff")
    elif et == "instruction_finding":
        _req(p["line_number"] >= 1 and p["untrusted_data"] and p["restricted"], "bad instruction_finding")
    elif et == "correction":
        _req(p["target_seq"] >= 1, "target_seq must be >= 1")


def project_for_model(event: Mapping[str, Any]) -> dict[str, Any]:
    et, p = event.get("event_type"), event.get("payload", {})
    if et == "instruction_finding" and isinstance(p, Mapping):
        keep = {k: p[k] for k in ("finding_type", "evidence_id", "line_number")}
        return {"seq": event.get("seq"), "event_type": et, "untrusted_data": True, **keep}
    pl = dict(p) if isinstance(p, Mapping) else {}
    return {"seq": event.get("seq"), "event_type": et, "utc_ts": event.get("utc_ts"), "payload": pl}


def filter_ordinary_report(events: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    o = [project_for_model(e) for e in events if e.get("event_type") != "instruction_finding"]
    r = [{"seq": e["seq"], **dict(e["payload"])} for e in events if e.get("event_type") == "instruction_finding"]
    return {"ordinary_events": o, "ordinary_count": len(o), "restricted_findings": r, "restricted_count": len(r)}


def _verify_file_0600(fd: int) -> int:
    st = os.fstat(fd)
    ok = stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == _MODE_FILE
    _req(ok and st.st_nlink == 1, "file must be unshared regular owner-only rw", LedgerIntegrityError)
    return fd


def _open_0600(path: Path, flags: int) -> int:
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_CLOEXEC, _MODE_FILE)
    try:
        return _verify_file_0600(fd)
    except BaseException:
        os.close(fd)
        raise


def _atomic_write(path: Path, data: bytes) -> None:
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, _MODE_FILE)
    try:
        os.fchmod(fd, _MODE_FILE)
        with os.fdopen(fd, "wb", buffering=0) as fh:
            fh.write(data)
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


class HuntLedger:
    """Append-only, hash-chained JSONL hunt ledger with independent head receipt and flock serialization."""

    def __init__(
        self,
        ledger_dir: Path,
        session_id: str,
        receipt_dir: Path | None = None,
        retention_until_utc: int = 0,
        legal_hold: bool = False,
    ) -> None:
        _req(bool(SESSION_ID_RE.fullmatch(session_id)) and _uint(retention_until_utc), "invalid session_id/retention")
        rdir = receipt_dir or ledger_dir
        self.session_id, self.retention_until_utc, self.legal_hold = session_id, retention_until_utc, legal_hold
        self.ledger_path, self.lock_path = ledger_dir / f"{session_id}.jsonl", ledger_dir / f"{session_id}.lock"
        self.receipt_path = rdir / f"{session_id}.receipt.json"
        for d in {ledger_dir, rdir}:
            if not d.exists():
                d.mkdir(parents=True, mode=_MODE_DIR)
                os.chmod(d, _MODE_DIR)
        self._chk_dirs()

    def _chk_dirs(self) -> None:
        for d in {self.ledger_path.parent, self.receipt_path.parent}:
            st = os.lstat(d)
            ok = stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == _MODE_DIR
            _req(ok, "ledger dir must be a real owner-only rwx directory", LedgerIntegrityError)

    @contextmanager
    def _locked(self) -> Iterator[None]:
        self._chk_dirs()
        with os.fdopen(_open_0600(self.lock_path, os.O_RDWR | os.O_CREAT), "r+b") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            yield

    def _load(self, raw: bytes, keys: frozenset[str], label: str) -> dict[str, Any]:
        try:
            d = bounded.loads(raw, MAX_LINE_BYTES)
        except (ValueError, UnicodeError) as exc:
            raise LedgerIntegrityError(f"invalid JSON in {label}") from exc
        _req(isinstance(d, dict) and set(d) == keys and raw == canonical_json(d), f"bad {label}", LedgerIntegrityError)
        return {str(k): v for k, v in d.items()}

    def _verify_locked(self) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
        rcpt: dict[str, Any] | None = None
        if self.receipt_path.exists():
            with os.fdopen(_open_0600(self.receipt_path, os.O_RDONLY), "rb") as fh:
                rraw = fh.read(MAX_LINE_BYTES + 1)
            _req(0 < len(rraw) <= MAX_LINE_BYTES and rraw.endswith(b"\n"), "corrupt receipt", LedgerIntegrityError)
            r = rcpt = self._load(rraw[:-1], RECEIPT_KEYS, "head receipt")
            ok_r = r["schema_version"] == SCHEMA_VERSION and r["session_id"] == self.session_id and _uint(r["head_seq"])
            ok_r = ok_r and r["head_seq"] >= 1 and r["entry_count"] == r["head_seq"] and _uint(r["updated_utc"])
            ok_r = ok_r and _uint(r["retention_until_utc"]) and type(r["legal_hold"]) is bool
            ok_r = ok_r and isinstance(r["head_hash"], str) and bool(HEX64_RE.fullmatch(r["head_hash"]))
            _req(ok_r, "bad receipt", LedgerIntegrityError)
        if not self.ledger_path.exists():
            _req(rcpt is None, "ledger missing while head receipt exists", LedgerIntegrityError)
            return [], None
        if rcpt is None:
            raise LedgerIntegrityError("independent head receipt unavailable for existing ledger")
        with os.fdopen(_open_0600(self.ledger_path, os.O_RDONLY), "rb") as fh:
            raw = fh.read(MAX_LEDGER_BYTES + 1)
        _req(0 < len(raw) <= MAX_LEDGER_BYTES and raw.endswith(b"\n"), "ledger truncated/empty", LedgerIntegrityError)
        events, prev = [], GENESIS_HASH
        for idx, lb in enumerate(raw.split(b"\n")[:-1], start=1):
            _req(0 < len(lb) <= MAX_LINE_BYTES, f"bad line size at seq {idx}", LedgerIntegrityError)
            e = self._load(lb, ENVELOPE_KEYS, f"seq {idx}")
            ok = e["schema_version"] == SCHEMA_VERSION and e["session_id"] == self.session_id and e["seq"] == idx
            ok = ok and e["prev_hash"] == prev and e["event_hash"] == event_digest(e)
            ok = ok and isinstance(e["policy_digest"], str) and bool(HEX64_RE.fullmatch(e["policy_digest"]))
            _req(ok, f"hash chain or sequence mismatch at seq {idx}", LedgerIntegrityError)
            prev = e["event_hash"]
            events.append(e)
        h = events[-1]
        ok_h = len(events) == rcpt["entry_count"] and h["seq"] == rcpt["head_seq"]
        _req(ok_h and h["event_hash"] == rcpt["head_hash"], "ledger head mismatch", LedgerIntegrityError)
        return events, rcpt

    def append(
        self,
        event_type: str,
        payload: Mapping[str, Any],
        actor_alias: str,
        operation_id: str,
        policy_digest: str,
        utc_ts: int,
    ) -> dict[str, Any]:
        ok_m = _ne(actor_alias) and _ne(operation_id) and isinstance(policy_digest, str) and _uint(utc_ts)
        _req(ok_m and bool(HEX64_RE.fullmatch(policy_digest)), "invalid envelope metadata")
        assert_clean_payload({"actor_alias": actor_alias, "operation_id": operation_id})
        validate_payload(event_type, payload)
        with self._locked():
            events, _ = self._verify_locked()
            seq, prev = len(events) + 1, (events[-1]["event_hash"] if events else GENESIS_HASH)
            rec: dict[str, Any] = {"schema_version": SCHEMA_VERSION, "session_id": self.session_id, "seq": seq}
            rec.update(utc_ts=utc_ts, actor_alias=actor_alias, operation_id=operation_id, event_type=event_type)
            rec.update(policy_digest=policy_digest, payload=dict(payload), prev_hash=prev)
            rec["event_hash"] = event_digest(rec)
            line = canonical_json(rec) + b"\n"
            _req(len(line) <= MAX_LINE_BYTES, "serialized ledger event exceeds MAX_LINE_BYTES")
            with os.fdopen(_open_0600(self.ledger_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND), "ab", 0) as fh:
                fh.write(line)
                os.fsync(fh.fileno())
            rcpt: dict[str, Any] = {"schema_version": SCHEMA_VERSION, "session_id": self.session_id, "head_seq": seq}
            rcpt.update(head_hash=rec["event_hash"], entry_count=seq, updated_utc=utc_ts, legal_hold=self.legal_hold)
            rcpt["retention_until_utc"] = self.retention_until_utc
            _atomic_write(self.receipt_path, canonical_json(rcpt) + b"\n")
            return rec

    def record_instruction_finding(
        self, *, evidence_id: str, line_number: int, finding_type: str, raw_line: str, **meta: Any
    ) -> dict[str, Any]:
        p: dict[str, Any] = {"evidence_id": evidence_id, "line_number": line_number, "finding_type": finding_type}
        p.update(untrusted_data=True, restricted=True, sanitized_excerpt=redact_sensitive(raw_line)[:MAX_EXCERPT_CHARS])
        return self.append(event_type="instruction_finding", payload=p, **meta)

    def verify(self, *, now_utc: int | None = None) -> dict[str, Any]:
        with self._locked():
            events, rcpt = self._verify_locked()
            overdue = rcpt is not None and now_utc is not None and 0 < rcpt["retention_until_utc"] < now_utc
            _req(not overdue, "ledger retention review is overdue", LedgerIntegrityError)
            h = events[-1] if events else None
            hs, hh = (h["seq"], h["event_hash"]) if h else (0, GENESIS_HASH)
            res: dict[str, Any] = {"session_id": self.session_id, "entry_count": len(events), "events": events}
            return res | {"head_seq": hs, "head_hash": hh, "receipt": rcpt}

    def dispose(self, *, now_utc: int) -> None:
        _req(_uint(now_utc), "now_utc must be a non-negative integer")
        with self._locked():
            _, rcpt = self._verify_locked()
            if rcpt is not None:
                ok_d = not rcpt["legal_hold"] and 0 < rcpt["retention_until_utc"] <= now_utc
                _req(ok_d, "refusing disposal under legal_hold or before retention", LedgerIntegrityError)
                self.ledger_path.unlink(missing_ok=True)
                self.receipt_path.unlink(missing_ok=True)
