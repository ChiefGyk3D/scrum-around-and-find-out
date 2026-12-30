# SPDX-License-Identifier: Apache-2.0
"""Strict typed handoff envelopes for implementer -> reviewer -> coordinator flows (#1306, Gap 45).

Validates worker completion handoff payloads mechanically against a closed schema:
- Required fields: `schema_version`, `format`, `stage`, `target_stage`, `issue`, `commit_sha`,
  `changed_files`, `test_results`, `cleanup`, `cia_impact`, `local_llm`, `created_at`, `attempt`,
  `envelope_sha256`.
- Rejects unknown fields, duplicate JSON keys, non-finite numbers, oversized payloads, control or
  invisible Unicode format characters, path traversals, tampered SHA-256 digests, and inconsistent
  test claims (such as `passed=True` with `exit_code != 0`).
- Provides a one-bounded-retry validator (`evaluate_handoff_attempt`) that returns `retry` on
  attempt 1 failure and `escalate` on attempt >= 2 failure.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import sys
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from safo import bounded, eval_diff, output
from safo.errors import ConfigError
from safo.trace import format_json_payload, open_safe_regular

ENVELOPE_FORMAT = "safo-handoff-envelope-1"
ENVELOPE_SCHEMA_VERSION = 1

STAGES: tuple[str, ...] = ("implementer", "reviewer", "coordinator")
Stage = Literal["implementer", "reviewer", "coordinator"]
ALLOWED_TRANSITIONS: frozenset[tuple[str, str]] = frozenset(
    {
        ("implementer", "reviewer"),
        ("implementer", "coordinator"),
        ("reviewer", "implementer"),
        ("reviewer", "coordinator"),
        ("coordinator", "implementer"),
        ("coordinator", "reviewer"),
    }
)
REVIEW_VERDICTS: tuple[str, ...] = ("approved", "changes-requested", "blocked", "n/a")
STOP_RULES: tuple[str, ...] = ("S1", "S2", "S3", "continue", "n/a")

MAX_ENVELOPE_BYTES = 128 * 1024
MAX_CHANGED_FILES = 500
MAX_TEST_RESULTS = 64
MAX_CLEANUP_ITEMS = 256
MAX_FINGERPRINTS = 256
MAX_ATTEMPTS = 2
MAX_NOTES_CHARS = 2_000

_SHA1_RE = re.compile(r"^[0-9a-f]{40}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ISSUE_RE = re.compile(r"^(?:[A-Za-z0-9-]+/[A-Za-z0-9._-]+#[1-9][0-9]{0,8}|[A-Z][A-Z0-9]{1,15}-[1-9][0-9]{0,8})$")
_UTC_ISO_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")

_REQUIRED_KEYS = frozenset(
    {
        "schema_version",
        "format",
        "stage",
        "target_stage",
        "issue",
        "commit_sha",
        "changed_files",
        "test_results",
        "cleanup",
        "cia_impact",
        "local_llm",
        "created_at",
        "attempt",
        "envelope_sha256",
    }
)
_OPTIONAL_KEYS = frozenset({"review_verdict", "stop_rule", "finding_fingerprints", "notes"})
_ALLOWED_KEYS = _REQUIRED_KEYS | _OPTIONAL_KEYS
_TEST_RESULT_KEYS = frozenset({"command", "exit_code", "passed", "summary"})
_CLEANUP_KEYS = frozenset({"removed", "kept"})
_CIA_KEYS = frozenset({"confidentiality", "integrity", "availability", "hardening_level"})


class HandoffEnvelopeError(ConfigError):
    """Invalid, tampered, oversized, or schema-violating handoff envelope (exit 2)."""


@dataclass(frozen=True)
class TestResult:
    command: str
    exit_code: int
    passed: bool
    summary: str = ""
    _has_summary: bool | None = field(default=None, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "command": self.command,
            "exit_code": self.exit_code,
            "passed": self.passed,
        }
        include_summary = self._has_summary if self._has_summary is not None else bool(self.summary)
        if include_summary:
            out["summary"] = self.summary
        return out


@dataclass(frozen=True)
class CleanupReport:
    removed: tuple[str, ...] = ()
    kept: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {"removed": list(self.removed), "kept": list(self.kept)}


@dataclass(frozen=True)
class CiaImpact:
    confidentiality: str
    integrity: str
    availability: str
    hardening_level: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "confidentiality": self.confidentiality,
            "integrity": self.integrity,
            "availability": self.availability,
            "hardening_level": self.hardening_level,
        }


@dataclass(frozen=True)
class HandoffEnvelope:
    schema_version: int
    format: str
    stage: str
    target_stage: str
    issue: str
    commit_sha: str
    changed_files: tuple[str, ...]
    test_results: tuple[TestResult, ...]
    cleanup: CleanupReport
    cia_impact: CiaImpact
    local_llm: str
    created_at: str
    attempt: int
    envelope_sha256: str
    review_verdict: str = "n/a"
    stop_rule: str = "n/a"
    finding_fingerprints: tuple[str, ...] = ()
    notes: str = ""
    _present_optional: frozenset[str] | None = field(default=None, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema_version": self.schema_version,
            "format": self.format,
            "stage": self.stage,
            "target_stage": self.target_stage,
            "issue": self.issue,
            "commit_sha": self.commit_sha,
            "changed_files": list(self.changed_files),
            "test_results": [t.to_dict() for t in self.test_results],
            "cleanup": self.cleanup.to_dict(),
            "cia_impact": self.cia_impact.to_dict(),
            "local_llm": self.local_llm,
            "created_at": self.created_at,
            "attempt": self.attempt,
            "envelope_sha256": self.envelope_sha256,
        }
        present = self._present_optional
        if (present is not None and "review_verdict" in present) or (present is None and self.review_verdict != "n/a"):
            out["review_verdict"] = self.review_verdict
        if (present is not None and "stop_rule" in present) or (present is None and self.stop_rule != "n/a"):
            out["stop_rule"] = self.stop_rule
        if (present is not None and "finding_fingerprints" in present) or (
            present is None and bool(self.finding_fingerprints)
        ):
            out["finding_fingerprints"] = list(self.finding_fingerprints)
        if (present is not None and "notes" in present) or (present is None and bool(self.notes)):
            out["notes"] = self.notes
        return out


@dataclass(frozen=True)
class HandoffValidationOutcome:
    """Result of validating a handoff attempt with bounded single retry before escalation."""

    valid: bool
    action: Literal["accept", "retry", "escalate"]
    attempt: int
    next_attempt: int | None
    errors: tuple[str, ...] = ()
    envelope: HandoffEnvelope | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "action": self.action,
            "attempt": self.attempt,
            "next_attempt": self.next_attempt,
            "errors": list(self.errors),
            "commit_sha": self.envelope.commit_sha if self.envelope is not None else "",
            "envelope_sha256": self.envelope.envelope_sha256 if self.envelope is not None else "",
        }


def _check_safe_str(value: Any, label: str, *, min_len: int = 1, max_len: int = 512) -> str:
    if not isinstance(value, str):
        raise HandoffEnvelopeError(f"{label} must be a string")
    if len(value) < min_len or len(value) > max_len:
        raise HandoffEnvelopeError(f"{label} length must be in [{min_len}, {max_len}]")
    if _CTRL_RE.search(value) or any(unicodedata.category(ch) == "Cf" for ch in value):
        raise HandoffEnvelopeError(f"{label} must not contain control or invisible format characters")
    if min_len > 0 and not value.strip():
        raise HandoffEnvelopeError(f"{label} must not be blank")
    return value


def _check_rel_path(value: Any, label: str) -> str:
    text = _check_safe_str(value, label, min_len=1, max_len=256).strip()
    if "\\" in text or text.startswith(("/", "~")) or _WINDOWS_DRIVE_RE.match(text):
        raise HandoffEnvelopeError(f"{label} must be a repo-relative POSIX path")
    if unicodedata.normalize("NFKC", text) != text:
        raise HandoffEnvelopeError(f"{label} must be NFKC-normalized")
    parts = text.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise HandoffEnvelopeError(f"{label} must not contain empty, '.', or '..' segments")
    return text


def compute_envelope_sha256(doc: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 over all handoff envelope fields except `envelope_sha256`."""
    body = {k: v for k, v in doc.items() if k != "envelope_sha256"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode(
        "utf-8"
    )
    return hashlib.sha256(canonical).hexdigest()


def build_handoff_envelope(
    *,
    stage: str,
    target_stage: str,
    issue: str,
    commit_sha: str,
    changed_files: Sequence[str],
    test_results: Sequence[TestResult],
    cleanup: CleanupReport,
    cia_impact: CiaImpact,
    local_llm: str,
    attempt: int = 1,
    review_verdict: str = "n/a",
    stop_rule: str = "n/a",
    finding_fingerprints: Sequence[str] = (),
    notes: str = "",
    now: dt.datetime | None = None,
) -> HandoffEnvelope:
    """Construct, validate, and SHA-256 seal a strict typed handoff envelope."""
    if isinstance(changed_files, str | bytes | bytearray):
        raise HandoffEnvelopeError("changed_files must be a sequence of paths, not a bare string")
    if isinstance(finding_fingerprints, str | bytes | bytearray):
        raise HandoffEnvelopeError("finding_fingerprints must be a sequence of SHA-256 hex strings")
    stamp = (now or dt.datetime.now(dt.UTC)).astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    raw_doc: dict[str, Any] = {
        "schema_version": ENVELOPE_SCHEMA_VERSION,
        "format": ENVELOPE_FORMAT,
        "stage": stage,
        "target_stage": target_stage,
        "issue": issue,
        "commit_sha": commit_sha,
        "changed_files": list(changed_files),
        "test_results": [t.to_dict() for t in test_results],
        "cleanup": cleanup.to_dict(),
        "cia_impact": cia_impact.to_dict(),
        "local_llm": local_llm,
        "created_at": stamp,
        "attempt": attempt,
    }
    if review_verdict != "n/a":
        raw_doc["review_verdict"] = review_verdict
    if stop_rule != "n/a":
        raw_doc["stop_rule"] = stop_rule
    if finding_fingerprints:
        raw_doc["finding_fingerprints"] = list(finding_fingerprints)
    if notes:
        raw_doc["notes"] = notes
    raw_doc["envelope_sha256"] = compute_envelope_sha256(raw_doc)
    return parse_handoff_envelope(raw_doc)


def parse_handoff_envelope(
    payload: str | bytes | Mapping[str, Any],
    *,
    expected_commit_sha: str | None = None,
    expected_issue: str | None = None,
    expected_stage: str | None = None,
) -> HandoffEnvelope:
    """Fail-closed parser and schema + digest validator for handoff envelopes."""
    doc: Any
    if isinstance(payload, str | bytes):
        raw_bytes = payload.encode("utf-8", "strict") if isinstance(payload, str) else payload
        if len(raw_bytes) > MAX_ENVELOPE_BYTES:
            raise HandoffEnvelopeError(f"handoff envelope exceeds byte cap ({MAX_ENVELOPE_BYTES})")
        try:
            doc = bounded.loads(raw_bytes, MAX_ENVELOPE_BYTES)
        except (ValueError, UnicodeError) as exc:
            raise HandoffEnvelopeError(f"invalid handoff envelope JSON: {exc}") from None
    elif isinstance(payload, Mapping):
        try:
            encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise HandoffEnvelopeError(f"handoff envelope mapping is not valid finite JSON: {exc}") from None
        if len(encoded) > MAX_ENVELOPE_BYTES:
            raise HandoffEnvelopeError(f"handoff envelope exceeds byte cap ({MAX_ENVELOPE_BYTES})")
        doc = payload
    else:
        raise HandoffEnvelopeError("handoff envelope must be a JSON string, bytes, or mapping")

    if not isinstance(doc, Mapping):
        raise HandoffEnvelopeError("handoff envelope top level must be a JSON object")

    keys = set(doc)
    unknown = keys - _ALLOWED_KEYS
    if unknown:
        raise HandoffEnvelopeError(f"handoff envelope has unknown fields: {', '.join(sorted(map(str, unknown))[:8])}")
    missing = _REQUIRED_KEYS - keys
    if missing:
        raise HandoffEnvelopeError(f"handoff envelope missing required fields: {', '.join(sorted(missing)[:8])}")

    if type(doc["schema_version"]) is not int or doc["schema_version"] != ENVELOPE_SCHEMA_VERSION:
        raise HandoffEnvelopeError(f"schema_version must be integer {ENVELOPE_SCHEMA_VERSION}")
    if doc["format"] != ENVELOPE_FORMAT:
        raise HandoffEnvelopeError(f"format must be {ENVELOPE_FORMAT!r}")

    stage = doc["stage"]
    target_stage = doc["target_stage"]
    if stage not in STAGES or target_stage not in STAGES:
        raise HandoffEnvelopeError("stage and target_stage must be in ('implementer', 'reviewer', 'coordinator')")
    if (stage, target_stage) not in ALLOWED_TRANSITIONS:
        raise HandoffEnvelopeError(f"disallowed handoff transition {stage!r} -> {target_stage!r}")
    if expected_stage is not None and stage != expected_stage:
        raise HandoffEnvelopeError(f"expected stage {expected_stage!r}, got {stage!r}")

    issue = _check_safe_str(doc["issue"], "issue", max_len=128)
    if not _ISSUE_RE.fullmatch(issue):
        raise HandoffEnvelopeError("issue must match 'owner/repo#N' or 'KEY-N'")
    if expected_issue is not None and issue != expected_issue:
        raise HandoffEnvelopeError("issue binding mismatch")

    commit_sha = _check_safe_str(doc["commit_sha"], "commit_sha", min_len=40, max_len=40)
    if not _SHA1_RE.fullmatch(commit_sha):
        raise HandoffEnvelopeError("commit_sha must be a 40-char lowercase hex SHA")
    if expected_commit_sha is not None:
        if not isinstance(expected_commit_sha, str) or not _SHA1_RE.fullmatch(expected_commit_sha):
            raise HandoffEnvelopeError("expected_commit_sha must be a 40-char lowercase hex SHA")
        if not hmac.compare_digest(commit_sha, expected_commit_sha):
            raise HandoffEnvelopeError("commit_sha binding mismatch")

    raw_files = doc["changed_files"]
    if not isinstance(raw_files, list) or not raw_files or len(raw_files) > MAX_CHANGED_FILES:
        raise HandoffEnvelopeError(f"changed_files must be a list of 1..{MAX_CHANGED_FILES} paths")
    changed_files: list[str] = []
    seen_files: set[str] = set()
    for idx, fpath in enumerate(raw_files):
        norm = _check_rel_path(fpath, f"changed_files[{idx}]")
        if norm in seen_files:
            raise HandoffEnvelopeError(f"duplicate path in changed_files: {norm!r}")
        seen_files.add(norm)
        changed_files.append(norm)

    raw_tests = doc["test_results"]
    if not isinstance(raw_tests, list) or not raw_tests or len(raw_tests) > MAX_TEST_RESULTS:
        raise HandoffEnvelopeError(f"test_results must be a list of 1..{MAX_TEST_RESULTS} entries")
    test_results: list[TestResult] = []
    for idx, item in enumerate(raw_tests):
        if not isinstance(item, Mapping):
            raise HandoffEnvelopeError(f"test_results[{idx}] must be an object")
        bad_t = set(item) - _TEST_RESULT_KEYS
        if bad_t or not {"command", "exit_code", "passed"} <= set(item):
            raise HandoffEnvelopeError(f"test_results[{idx}] has missing or unknown fields")
        cmd = _check_safe_str(item["command"], f"test_results[{idx}].command", max_len=512)
        rc = item["exit_code"]
        if type(rc) is not int or not 0 <= rc <= 255:
            raise HandoffEnvelopeError(f"test_results[{idx}].exit_code must be an integer in [0, 255]")
        passed = item["passed"]
        if type(passed) is not bool:
            raise HandoffEnvelopeError(f"test_results[{idx}].passed must be a boolean")
        if passed and rc != 0:
            raise HandoffEnvelopeError(f"test_results[{idx}] claims passed=True with non-zero exit_code {rc}")
        has_summary = "summary" in item
        summary = _check_safe_str(item.get("summary", ""), f"test_results[{idx}].summary", min_len=0, max_len=512)
        test_results.append(
            TestResult(command=cmd, exit_code=rc, passed=passed, summary=summary, _has_summary=has_summary)
        )

    raw_cleanup = doc["cleanup"]
    if not isinstance(raw_cleanup, Mapping) or set(raw_cleanup) != _CLEANUP_KEYS:
        raise HandoffEnvelopeError("cleanup must be an object with exactly 'removed' and 'kept' lists")
    removed_raw, kept_raw = raw_cleanup["removed"], raw_cleanup["kept"]
    if (
        not isinstance(removed_raw, list)
        or not isinstance(kept_raw, list)
        or len(removed_raw) > MAX_CLEANUP_ITEMS
        or len(kept_raw) > MAX_CLEANUP_ITEMS
    ):
        raise HandoffEnvelopeError(f"cleanup lists must contain at most {MAX_CLEANUP_ITEMS} entries")
    cleanup = CleanupReport(
        removed=tuple(_check_safe_str(x, f"cleanup.removed[{i}]", max_len=256) for i, x in enumerate(removed_raw)),
        kept=tuple(_check_safe_str(x, f"cleanup.kept[{i}]", max_len=256) for i, x in enumerate(kept_raw)),
    )

    raw_cia = doc["cia_impact"]
    if not isinstance(raw_cia, Mapping) or set(raw_cia) != _CIA_KEYS:
        raise HandoffEnvelopeError(
            "cia_impact must have exactly 'confidentiality', 'integrity', 'availability', 'hardening_level'"
        )
    cia = CiaImpact(
        confidentiality=_check_safe_str(raw_cia["confidentiality"], "cia_impact.confidentiality", max_len=512),
        integrity=_check_safe_str(raw_cia["integrity"], "cia_impact.integrity", max_len=512),
        availability=_check_safe_str(raw_cia["availability"], "cia_impact.availability", max_len=512),
        hardening_level=_check_safe_str(raw_cia["hardening_level"], "cia_impact.hardening_level", max_len=128),
    )

    local_llm = _check_safe_str(doc["local_llm"], "local_llm", max_len=256)
    created_at = _check_safe_str(doc["created_at"], "created_at", min_len=20, max_len=20)
    if not _UTC_ISO_RE.fullmatch(created_at):
        raise HandoffEnvelopeError("created_at must be UTC ISO-8601 (YYYY-MM-DDTHH:MM:SSZ)")
    try:
        dt.datetime.strptime(created_at, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise HandoffEnvelopeError("created_at is not a valid calendar timestamp") from None

    attempt = doc["attempt"]
    if type(attempt) is not int or not 1 <= attempt <= MAX_ATTEMPTS:
        raise HandoffEnvelopeError(f"attempt must be an integer in [1, {MAX_ATTEMPTS}]")

    raw_verdict = doc.get("review_verdict", "n/a")
    if not isinstance(raw_verdict, str) or raw_verdict not in REVIEW_VERDICTS:
        raise HandoffEnvelopeError(f"review_verdict must be one of {REVIEW_VERDICTS}")
    review_verdict = raw_verdict
    raw_stop = doc.get("stop_rule", "n/a")
    if not isinstance(raw_stop, str) or raw_stop not in STOP_RULES:
        raise HandoffEnvelopeError(f"stop_rule must be one of {STOP_RULES}")
    stop_rule = raw_stop
    if stage == "reviewer" and (review_verdict == "n/a" or stop_rule == "n/a"):
        raise HandoffEnvelopeError("reviewer handoff must declare explicit review_verdict and stop_rule")

    raw_fps = doc.get("finding_fingerprints", [])
    if not isinstance(raw_fps, list) or len(raw_fps) > MAX_FINGERPRINTS:
        raise HandoffEnvelopeError(f"finding_fingerprints must be a list of at most {MAX_FINGERPRINTS} hashes")
    fps: list[str] = []
    for idx, fp in enumerate(raw_fps):
        if not isinstance(fp, str) or not _SHA256_RE.fullmatch(fp):
            raise HandoffEnvelopeError(f"finding_fingerprints[{idx}] must be a 64-char hex SHA-256")
        fps.append(fp)

    notes = _check_safe_str(doc.get("notes", ""), "notes", min_len=0, max_len=MAX_NOTES_CHARS)

    digest = doc["envelope_sha256"]
    if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
        raise HandoffEnvelopeError("envelope_sha256 must be a 64-char lowercase hex SHA-256")
    computed = compute_envelope_sha256(doc)
    if not hmac.compare_digest(digest, computed):
        raise HandoffEnvelopeError("envelope_sha256 integrity check failed (payload tampered)")

    return HandoffEnvelope(
        schema_version=ENVELOPE_SCHEMA_VERSION,
        format=ENVELOPE_FORMAT,
        stage=stage,
        target_stage=target_stage,
        issue=issue,
        commit_sha=commit_sha,
        changed_files=tuple(changed_files),
        test_results=tuple(test_results),
        cleanup=cleanup,
        cia_impact=cia,
        local_llm=local_llm,
        created_at=created_at,
        attempt=attempt,
        envelope_sha256=digest,
        review_verdict=review_verdict,
        stop_rule=stop_rule,
        finding_fingerprints=tuple(fps),
        notes=notes,
        _present_optional=frozenset(keys & _OPTIONAL_KEYS),
    )


def evaluate_handoff_attempt(
    payload: str | bytes | Mapping[str, Any],
    *,
    attempt: int = 1,
    expected_commit_sha: str | None = None,
    expected_issue: str | None = None,
    expected_stage: str | None = None,
) -> HandoffValidationOutcome:
    """Validate a handoff envelope with one bounded retry (attempt 1 -> retry, attempt >= 2 -> escalate)."""
    if type(attempt) is not int or attempt < 1:
        raise HandoffEnvelopeError("attempt must be an integer >= 1")
    try:
        env = parse_handoff_envelope(
            payload,
            expected_commit_sha=expected_commit_sha,
            expected_issue=expected_issue,
            expected_stage=expected_stage,
        )
        if env.attempt != attempt:
            raise HandoffEnvelopeError(f"envelope attempt {env.attempt} does not match expected attempt {attempt}")
    except HandoffEnvelopeError as exc:
        if attempt < MAX_ATTEMPTS:
            return HandoffValidationOutcome(
                valid=False,
                action="retry",
                attempt=attempt,
                next_attempt=attempt + 1,
                errors=(str(exc),),
            )
        return HandoffValidationOutcome(
            valid=False,
            action="escalate",
            attempt=attempt,
            next_attempt=None,
            errors=(str(exc),),
        )
    return HandoffValidationOutcome(
        valid=True,
        action="accept",
        attempt=attempt,
        next_attempt=None,
        envelope=env,
    )


def load_handoff_envelope(
    path: Path,
    *,
    expected_commit_sha: str | None = None,
    expected_issue: str | None = None,
    expected_stage: str | None = None,
) -> HandoffEnvelope:
    """Load and validate a handoff envelope JSON file safely via O_NOFOLLOW."""
    abs_path = path if path.is_absolute() else Path(os.path.abspath(path))
    if ".." in path.parts:
        raise HandoffEnvelopeError("handoff envelope path must not contain parent traversal")
    try:
        raw = open_safe_regular(abs_path, max_bytes=MAX_ENVELOPE_BYTES, allow_missing=False)
    except ConfigError as exc:
        raise HandoffEnvelopeError(str(exc)) from None
    if raw is None:
        raise HandoffEnvelopeError("handoff envelope file not found")
    return parse_handoff_envelope(
        raw,
        expected_commit_sha=expected_commit_sha,
        expected_issue=expected_issue,
        expected_stage=expected_stage,
    )


def write_handoff_envelope(path: Path, envelope: HandoffEnvelope, *, overwrite: bool = False) -> None:
    """Re-verify and atomically write a handoff envelope (mode 0600, O_NOFOLLOW)."""
    doc = envelope.to_dict()
    parse_handoff_envelope(doc)
    payload = json.dumps(doc, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n"
    if len(payload.encode("utf-8")) > MAX_ENVELOPE_BYTES:
        raise HandoffEnvelopeError(f"serialized handoff envelope exceeds byte cap ({MAX_ENVELOPE_BYTES})")
    try:
        eval_diff.write_text_private(path, payload, overwrite=overwrite)
    except eval_diff.EvalDiffError as exc:
        raise HandoffEnvelopeError(str(exc)) from None


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m safo.handoff_envelope",
        description="Validate and verify strict typed handoff envelopes.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)
    val = sub.add_parser("validate", help="validate a handoff envelope JSON file with bounded retry semantics")
    val.add_argument("--file", required=True, type=Path, help="handoff envelope JSON path")
    val.add_argument("--attempt", type=int, default=1)
    val.add_argument("--expected-commit", default=None)
    val.add_argument("--expected-issue", default=None)
    val.add_argument("--expected-stage", choices=STAGES, default=None)
    val.add_argument("--json", dest="as_json", action="store_true")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "validate":
            abs_path = args.file if args.file.is_absolute() else Path(os.path.abspath(args.file))
            if ".." in args.file.parts:
                raise HandoffEnvelopeError("handoff envelope path must not contain parent traversal")
            raw = open_safe_regular(abs_path, max_bytes=MAX_ENVELOPE_BYTES, allow_missing=False)
            if raw is None:
                raise HandoffEnvelopeError("handoff envelope file not found")
            outcome = evaluate_handoff_attempt(
                raw,
                attempt=args.attempt,
                expected_commit_sha=args.expected_commit,
                expected_issue=args.expected_issue,
                expected_stage=args.expected_stage,
            )
            if args.as_json:
                rendered = format_json_payload("safo handoff validate", outcome.to_dict(), ok=outcome.valid)
                output.write(sys.stdout, rendered)
            else:
                if outcome.errors:
                    detail = "; ".join(outcome.errors)
                elif outcome.envelope is not None:
                    detail = outcome.envelope.commit_sha[:12]
                else:
                    detail = ""
                line = f"handoff validate: action={outcome.action} attempt={outcome.attempt} {detail}".strip()
                output.write(sys.stdout, line)
            return 0 if outcome.valid else 1
    except (HandoffEnvelopeError, ConfigError, ValueError) as exc:
        output.write(sys.stderr, f"safo-handoff-envelope: {exc}")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
