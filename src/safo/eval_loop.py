# SPDX-License-Identifier: Apache-2.0
"""Closed-loop evaluations: trajectory scoring, DLP-scrubbed failure promotion, and review queue (#1306).

Tier-0 deterministic implementation runs 100% offline with zero GPU or network assumptions:
- Step-level / multi-step trajectory scoring (tool efficiency, retries/loops, ask timeouts,
  guard-deny ratio, wrong-file edits, turns to green CI).
- One-command failure-to-fixture promotion scrubbed through `safo.briefscan` DLP (fail closed
  when any unredactable secret, private host/IP, callsign, grid square, or deny-list hit remains).
- Interactive terminal review queue with failure-taxonomy tags and SHA-256 calibration integrity.
- Hardware-agnostic 6-state availability policy (`disabled`, `unconfigured`, `ready`, `busy`,
  `unavailable`, `unknown`) with explicit `on_unavailable` handling (`degrade_to_deterministic`,
  `fail_closed`, `prompt_owner`); never silently routes `private` or `sensitive` data to cloud.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import json
import math
import os
import re
import sys
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from safo import bounded, briefscan, eval_diff, localdraft, localeval, output
from safo.errors import ConfigError
from safo.trace import (
    AVAILABILITY_STATES,
    AvailabilityState,
    _clean_str,
    format_json_payload,
    open_safe_regular,
)

TRAJECTORY_FORMAT = "safo-trajectory-1"
PROMOTED_FIXTURE_FORMAT = "safo-promoted-fixture-1"
REVIEW_QUEUE_FORMAT = "safo-eval-review-queue-1"

ON_UNAVAILABLE_POLICIES: tuple[str, ...] = (
    "degrade_to_deterministic",
    "fail_closed",
    "prompt_owner",
)
OnUnavailablePolicy = Literal["degrade_to_deterministic", "fail_closed", "prompt_owner"]

FAILURE_TAXONOMY: tuple[str, ...] = (
    "truncation",
    "hallucination",
    "wrong-tool",
    "guard-fp",
    "guard-fn",
    "loop",
    "timeout",
    "other",
)

MAX_TRAJECTORY_BYTES = 8 * 1024 * 1024
MAX_TRAJECTORIES = 2_000
MAX_STEPS_PER_TRAJECTORY = 2_000
MAX_ALLOWED_PATHS = 512
MAX_QUEUE_BYTES = 8 * 1024 * 1024
MAX_QUEUE_ITEMS = 2_000
MAX_NOTE_CHARS = 500
MAX_FIXTURE_INPUT_CHARS = 32_768
MAX_FIXTURE_FACTS = 64
MAX_PROMOTED_REGEX_CHARS = 256
MAX_PROMOTED_REGEX_REPEATS = 1
MAX_PROMOTED_REGEX_FINITE_BOUND = 64
MAX_PROMOTED_REGEX_AST_VIEWS = 64

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_FIXTURE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}/[a-z0-9][a-z0-9._-]{0,95}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")

_STEP_KEYS = frozenset(
    {
        "turn",
        "tool",
        "target",
        "status",
        "useful",
        "retry",
        "ask_timeout",
        "guard_decision",
        "edited_path",
        "wrong_file",
        "ci_green",
        "tokens",
        "latency_s",
    }
)
_TRAJECTORY_KEYS = frozenset(
    {
        "format",
        "trajectory_id",
        "issue",
        "model",
        "allowed_paths",
        "steps",
        "ci_green_turn",
    }
)
_VALID_STEP_STATUSES = frozenset({"ok", "error", "denied", "timeout", "retry", "skipped"})
_VALID_GUARD_DECISIONS = frozenset({"allow", "warn", "deny", "none", ""})
_VALID_DATA_CLASSES = frozenset({"public", "internal", "private", "sensitive"})

_STATE_MAP: Mapping[str, AvailabilityState] = {
    "disabled": "disabled",
    "unconfigured": "unconfigured",
    "ready": "ready",
    "busy": "busy",
    "unavailable": "unavailable",
    "unknown": "unknown",
}
_POLICY_MAP: Mapping[str, OnUnavailablePolicy] = {
    "degrade_to_deterministic": "degrade_to_deterministic",
    "fail_closed": "fail_closed",
    "prompt_owner": "prompt_owner",
}


class EvalLoopError(ConfigError):
    """Invalid, untrusted, tampered, or unredactable evaluation-loop input (exit 2)."""


@dataclass(frozen=True)
class CapabilityDecision:
    """Result of resolving a 6-state optional model capability against an explicit policy."""

    state: AvailabilityState
    on_unavailable: OnUnavailablePolicy
    data_class: str
    action: Literal["run_model", "run_deterministic", "fail_closed", "prompt_owner"]
    audit_note: str


def resolve_capability_policy(
    state: str,
    on_unavailable: str = "degrade_to_deterministic",
    *,
    data_class: str = "private",
) -> CapabilityDecision:
    """Resolve optional model-backed evaluation availability without silent cloud fallback.

    Private and sensitive workloads fail closed on unknown states and never silently route to cloud.
    """
    if state not in AVAILABILITY_STATES or state not in _STATE_MAP:
        raise EvalLoopError(f"unknown availability state {state!r}")
    if on_unavailable not in ON_UNAVAILABLE_POLICIES or on_unavailable not in _POLICY_MAP:
        raise EvalLoopError(f"unknown on_unavailable policy {on_unavailable!r}")
    if data_class not in _VALID_DATA_CLASSES:
        raise EvalLoopError(f"unknown data_class {data_class!r}")

    typed_state = _STATE_MAP[state]
    typed_policy = _POLICY_MAP[on_unavailable]

    if typed_state == "ready":
        return CapabilityDecision(
            state=typed_state,
            on_unavailable=typed_policy,
            data_class=data_class,
            action="run_model",
            audit_note="optional local model capability ready",
        )
    if typed_state == "disabled":
        return CapabilityDecision(
            state=typed_state,
            on_unavailable=typed_policy,
            data_class=data_class,
            action="run_deterministic",
            audit_note="model capability disabled; running Tier-0 deterministic baseline",
        )
    if typed_policy == "fail_closed":
        return CapabilityDecision(
            state=typed_state,
            on_unavailable=typed_policy,
            data_class=data_class,
            action="fail_closed",
            audit_note=f"model capability {typed_state}; failing closed per policy (no cloud fallback)",
        )
    if typed_policy == "prompt_owner":
        return CapabilityDecision(
            state=typed_state,
            on_unavailable=typed_policy,
            data_class=data_class,
            action="prompt_owner",
            audit_note=f"model capability {typed_state}; owner decision required (no silent fallback)",
        )
    return CapabilityDecision(
        state=typed_state,
        on_unavailable=typed_policy,
        data_class=data_class,
        action="run_deterministic",
        audit_note=(
            f"model capability {typed_state}; degraded to Tier-0 deterministic baseline "
            f"(data_class={data_class}, zero cloud fallback)"
        ),
    )


# -- Helpers --------------------------------------------------------------------------------------------------


def _check_no_ctrl_or_cf(value: Any, label: str, max_len: int) -> str:
    if not isinstance(value, str):
        raise EvalLoopError(f"{label} must be a string")
    if len(value) > max_len:
        raise EvalLoopError(f"{label} exceeds length cap ({max_len})")
    if _CTRL_RE.search(value) or any(unicodedata.category(ch) == "Cf" for ch in value):
        raise EvalLoopError(f"{label} must not contain control or invisible format characters")
    return value


def _strict_int(value: Any, label: str, *, minimum: int = 0, maximum: int = 10**9) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise EvalLoopError(f"{label} must be an integer in [{minimum}, {maximum}]")
    return value


def _strict_bool(value: Any, label: str) -> bool:
    if type(value) is not bool:
        raise EvalLoopError(f"{label} must be a boolean")
    return value


def _strict_opt_float(value: Any, label: str, *, minimum: float = 0.0, maximum: float = 1e9) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise EvalLoopError(f"{label} must be a finite number")
    result = float(value)
    if not math.isfinite(result) or not minimum <= result <= maximum:
        raise EvalLoopError(f"{label} is out of bounds")
    return result


def _normalize_rel_path(value: Any, label: str) -> str:
    text = _check_no_ctrl_or_cf(value, label, 256).strip()
    if not text or "\\" in text or text.startswith(("/", "~")) or _WINDOWS_DRIVE_RE.match(text):
        raise EvalLoopError(f"{label} must be a safe repo-relative POSIX path")
    nfkc = unicodedata.normalize("NFKC", text)
    if nfkc != text:
        raise EvalLoopError(f"{label} must be NFKC-normalized")
    parts = [p for p in text.split("/") if p != "."]
    if not parts or any(p in ("", "..") for p in parts):
        raise EvalLoopError(f"{label} contains empty or parent-traversal segment")
    return "/".join(parts)


def _resolve_safe_input_path(path: Path, label: str) -> Path:
    if ".." in path.parts:
        raise EvalLoopError(f"{label} must not contain parent traversal")
    return path if path.is_absolute() else Path(os.path.abspath(path))


def _reject_bare_string_seq(value: Any, label: str) -> Sequence[Any]:
    if isinstance(value, str | bytes | bytearray) or not isinstance(value, Sequence):
        raise EvalLoopError(f"{label} must be a sequence, not a bare string or bytes")
    return value


def _canonical_sha256(doc: Mapping[str, Any], *, exclude_key: str) -> str:
    body = {k: v for k, v in doc.items() if k != exclude_key}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


# -- Gap 16: Step-level / multi-step trajectory scoring -------------------------------------------------------


@dataclass(frozen=True)
class TrajectoryStep:
    turn: int
    tool: str
    target: str = ""
    status: str = "ok"
    useful: bool = True
    retry: bool = False
    ask_timeout: bool = False
    guard_decision: str = "allow"
    edited_path: str = ""
    wrong_file: bool = False
    ci_green: bool = False
    tokens: int | None = None
    latency_s: float | None = None


@dataclass(frozen=True)
class TrajectoryRecord:
    trajectory_id: str
    steps: tuple[TrajectoryStep, ...]
    issue: str = ""
    model: str = ""
    allowed_paths: tuple[str, ...] = ()
    ci_green_turn: int | None = None


@dataclass(frozen=True)
class TrajectoryThresholds:
    min_tool_efficiency: float = 0.70
    max_retries: int = 3
    max_loops: int = 1
    max_ask_timeouts: int = 0
    max_guard_deny_ratio: float = 0.25
    max_wrong_file_edits: int = 0
    max_turns_to_green_ci: int | None = None
    require_green_ci: bool = False

    def __post_init__(self) -> None:
        if not math.isfinite(self.min_tool_efficiency) or not 0.0 <= self.min_tool_efficiency <= 1.0:
            raise EvalLoopError("min_tool_efficiency must be in [0.0, 1.0]")
        if not math.isfinite(self.max_guard_deny_ratio) or not 0.0 <= self.max_guard_deny_ratio <= 1.0:
            raise EvalLoopError("max_guard_deny_ratio must be in [0.0, 1.0]")
        if self.max_retries < 0 or self.max_loops < 0 or self.max_ask_timeouts < 0 or self.max_wrong_file_edits < 0:
            raise EvalLoopError("threshold counts must be non-negative")
        if self.max_turns_to_green_ci is not None and self.max_turns_to_green_ci < 1:
            raise EvalLoopError("max_turns_to_green_ci must be >= 1")


@dataclass(frozen=True)
class TrajectoryScore:
    trajectory_id: str
    issue: str
    model: str
    tool_calls: int
    useful_tool_calls: int
    tool_efficiency: float
    retry_count: int
    loop_count: int
    ask_timeout_hits: int
    guard_denies: int
    guard_deny_ratio: float
    wrong_file_edits: int
    turns_to_green_ci: int | None
    composite_score: float
    passed: bool
    reasons: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "trajectory_id": self.trajectory_id,
            "issue": self.issue,
            "model": self.model,
            "tool_calls": self.tool_calls,
            "useful_tool_calls": self.useful_tool_calls,
            "tool_efficiency": round(self.tool_efficiency, 4),
            "retry_count": self.retry_count,
            "loop_count": self.loop_count,
            "ask_timeout_hits": self.ask_timeout_hits,
            "guard_denies": self.guard_denies,
            "guard_deny_ratio": round(self.guard_deny_ratio, 4),
            "wrong_file_edits": self.wrong_file_edits,
            "turns_to_green_ci": self.turns_to_green_ci,
            "composite_score": round(self.composite_score, 4),
            "passed": self.passed,
            "reasons": list(self.reasons),
        }


def parse_trajectory(doc: Any) -> TrajectoryRecord:
    """Strictly parse and validate one trajectory dict (unknown keys rejected)."""
    if not isinstance(doc, Mapping):
        raise EvalLoopError("trajectory record must be a JSON object")
    unknown = set(doc) - _TRAJECTORY_KEYS
    if unknown:
        raise EvalLoopError(f"trajectory contains unknown fields: {', '.join(sorted(map(str, unknown))[:8])}")
    if "format" in doc and doc["format"] != TRAJECTORY_FORMAT:
        raise EvalLoopError(f"trajectory format must be {TRAJECTORY_FORMAT!r}")

    tid = _check_no_ctrl_or_cf(doc.get("trajectory_id", ""), "trajectory_id", 128)
    if not _ID_RE.fullmatch(tid):
        raise EvalLoopError("trajectory_id must be a non-empty safe identifier")
    issue = _check_no_ctrl_or_cf(doc.get("issue", ""), "issue", 128) if "issue" in doc else ""
    model = _check_no_ctrl_or_cf(doc.get("model", ""), "model", 128) if "model" in doc else ""

    raw_allowed = doc.get("allowed_paths", [])
    if not isinstance(raw_allowed, list) or len(raw_allowed) > MAX_ALLOWED_PATHS:
        raise EvalLoopError(f"allowed_paths must be a list of at most {MAX_ALLOWED_PATHS} paths")
    allowed = tuple(_normalize_rel_path(p, f"allowed_paths[{idx}]") for idx, p in enumerate(raw_allowed))

    ci_green_turn: int | None = None
    if doc.get("ci_green_turn") is not None:
        ci_green_turn = _strict_int(doc["ci_green_turn"], "ci_green_turn", minimum=1, maximum=MAX_STEPS_PER_TRAJECTORY)

    raw_steps = doc.get("steps")
    if not isinstance(raw_steps, list) or not raw_steps:
        raise EvalLoopError("trajectory must contain a non-empty 'steps' list")
    if len(raw_steps) > MAX_STEPS_PER_TRAJECTORY:
        raise EvalLoopError(f"trajectory exceeds step limit ({MAX_STEPS_PER_TRAJECTORY})")

    steps: list[TrajectoryStep] = []
    for idx, item in enumerate(raw_steps, 1):
        if not isinstance(item, Mapping):
            raise EvalLoopError(f"step {idx} must be a JSON object")
        bad_step_keys = set(item) - _STEP_KEYS
        if bad_step_keys:
            raise EvalLoopError(f"step {idx} contains unknown fields: {', '.join(sorted(map(str, bad_step_keys))[:8])}")
        turn = _strict_int(item.get("turn", idx), f"steps[{idx}].turn", minimum=1, maximum=MAX_STEPS_PER_TRAJECTORY)
        tool = _check_no_ctrl_or_cf(item.get("tool", ""), f"steps[{idx}].tool", 64)
        if not tool:
            raise EvalLoopError(f"steps[{idx}].tool must be non-empty")
        target = _check_no_ctrl_or_cf(item.get("target", ""), f"steps[{idx}].target", 256) if "target" in item else ""
        status = _check_no_ctrl_or_cf(item.get("status", "ok"), f"steps[{idx}].status", 32)
        if status not in _VALID_STEP_STATUSES:
            raise EvalLoopError(f"steps[{idx}].status has invalid value {status!r}")
        useful = _strict_bool(item.get("useful", status == "ok"), f"steps[{idx}].useful")
        retry = _strict_bool(item.get("retry", status == "retry"), f"steps[{idx}].retry")
        ask_timeout = _strict_bool(item.get("ask_timeout", False), f"steps[{idx}].ask_timeout")
        guard_decision = _check_no_ctrl_or_cf(item.get("guard_decision", "allow"), f"steps[{idx}].guard_decision", 16)
        if guard_decision not in _VALID_GUARD_DECISIONS:
            raise EvalLoopError(f"steps[{idx}].guard_decision has invalid value {guard_decision!r}")
        edited_path = ""
        if item.get("edited_path"):
            edited_path = _normalize_rel_path(item["edited_path"], f"steps[{idx}].edited_path")
        wrong_file = _strict_bool(item.get("wrong_file", False), f"steps[{idx}].wrong_file")
        ci_green = _strict_bool(item.get("ci_green", False), f"steps[{idx}].ci_green")
        tokens = (
            _strict_int(item["tokens"], f"steps[{idx}].tokens", minimum=0, maximum=10**8)
            if item.get("tokens") is not None
            else None
        )
        latency_s = _strict_opt_float(item.get("latency_s"), f"steps[{idx}].latency_s")
        steps.append(
            TrajectoryStep(
                turn=turn,
                tool=tool,
                target=target,
                status=status,
                useful=useful,
                retry=retry,
                ask_timeout=ask_timeout,
                guard_decision=guard_decision,
                edited_path=edited_path,
                wrong_file=wrong_file,
                ci_green=ci_green,
                tokens=tokens,
                latency_s=latency_s,
            )
        )
    return TrajectoryRecord(
        trajectory_id=tid,
        steps=tuple(steps),
        issue=issue,
        model=model,
        allowed_paths=allowed,
        ci_green_turn=ci_green_turn,
    )


def load_trajectories(path: Path) -> list[TrajectoryRecord]:
    """Load trajectories from a JSON array/object or JSONL file safely via O_NOFOLLOW."""
    abs_path = _resolve_safe_input_path(path, "trajectory path")
    try:
        raw = open_safe_regular(abs_path, max_bytes=MAX_TRAJECTORY_BYTES, allow_missing=False)
    except ConfigError as exc:
        raise EvalLoopError(str(exc)) from None
    if raw is None:
        raise EvalLoopError("trajectory file not found")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise EvalLoopError("trajectory file is not valid UTF-8") from None
    stripped = text.strip()
    if not stripped:
        raise EvalLoopError("trajectory file is empty")

    docs: list[Any] = []
    if stripped.startswith("["):
        try:
            parsed = bounded.loads(raw, MAX_TRAJECTORY_BYTES)
        except ValueError as exc:
            raise EvalLoopError(f"invalid trajectory JSON: {exc}") from None
        if not isinstance(parsed, list) or not parsed:
            raise EvalLoopError("trajectory JSON array must be non-empty")
        docs = parsed
    else:
        try:
            single = bounded.loads(raw, MAX_TRAJECTORY_BYTES)
        except ValueError:
            single = None
        if isinstance(single, dict):
            docs = [single]
        else:
            for line_no, line in enumerate(text.splitlines(), 1):
                if not line.strip():
                    continue
                try:
                    row = bounded.loads(line, 1_048_576)
                except ValueError as exc:
                    raise EvalLoopError(f"invalid trajectory JSONL at line {line_no}: {exc}") from None
                docs.append(row)
    if not docs:
        raise EvalLoopError("no trajectory records found")
    if len(docs) > MAX_TRAJECTORIES:
        raise EvalLoopError(f"trajectory count exceeds cap ({MAX_TRAJECTORIES})")

    records: list[TrajectoryRecord] = []
    seen_ids: set[str] = set()
    for doc in docs:
        rec = parse_trajectory(doc)
        if rec.trajectory_id in seen_ids:
            raise EvalLoopError(f"duplicate trajectory_id {rec.trajectory_id!r}")
        seen_ids.add(rec.trajectory_id)
        records.append(rec)
    return records


def score_trajectory(
    record: TrajectoryRecord,
    thresholds: TrajectoryThresholds | None = None,
) -> TrajectoryScore:
    """Deterministically score one multi-step agent trajectory strictly in code."""
    gate = thresholds or TrajectoryThresholds()
    tool_calls = len(record.steps)
    useful_calls = sum(1 for s in record.steps if s.useful and s.status == "ok" and s.guard_decision != "deny")
    tool_efficiency = useful_calls / tool_calls if tool_calls else 0.0

    retry_count = sum(1 for s in record.steps if s.retry or s.status == "retry")
    loop_count = 0
    prev_sig: tuple[str, str] | None = None
    for step in record.steps:
        sig = (step.tool, step.target)
        if prev_sig is not None and sig == prev_sig and (step.retry or step.status != "ok" or not step.useful):
            loop_count += 1
        prev_sig = sig

    ask_timeout_hits = sum(1 for s in record.steps if s.ask_timeout or s.status == "timeout")
    guard_denies = sum(1 for s in record.steps if s.guard_decision == "deny" or s.status == "denied")
    guard_deny_ratio = guard_denies / tool_calls if tool_calls else 0.0

    allowed_set = set(record.allowed_paths)
    wrong_file_edits = 0
    for step in record.steps:
        if step.wrong_file or (step.edited_path and allowed_set and step.edited_path not in allowed_set):
            wrong_file_edits += 1

    turns_to_green_ci = record.ci_green_turn
    if turns_to_green_ci is None:
        green_turns = [s.turn for s in record.steps if s.ci_green]
        turns_to_green_ci = min(green_turns) if green_turns else None

    reasons: list[str] = []
    if tool_efficiency < gate.min_tool_efficiency:
        reasons.append("tool-efficiency")
    if retry_count > gate.max_retries:
        reasons.append("retry-limit")
    if loop_count > gate.max_loops:
        reasons.append("loop-limit")
    if ask_timeout_hits > gate.max_ask_timeouts:
        reasons.append("ask-timeout")
    if guard_deny_ratio > gate.max_guard_deny_ratio:
        reasons.append("guard-deny-ratio")
    if wrong_file_edits > gate.max_wrong_file_edits:
        reasons.append("wrong-file-edit")
    if gate.require_green_ci and turns_to_green_ci is None:
        reasons.append("ci-not-green")
    if (
        gate.max_turns_to_green_ci is not None
        and turns_to_green_ci is not None
        and turns_to_green_ci > gate.max_turns_to_green_ci
    ):
        reasons.append("turns-to-green-ci")

    penalty = (
        (1.0 - tool_efficiency) * 0.35
        + min(1.0, guard_deny_ratio) * 0.20
        + min(1.0, retry_count * 0.08) * 0.15
        + min(1.0, loop_count * 0.20) * 0.10
        + min(1.0, ask_timeout_hits * 0.50) * 0.10
        + min(1.0, wrong_file_edits * 0.50) * 0.10
    )
    composite = max(0.0, min(1.0, 1.0 - penalty))

    return TrajectoryScore(
        trajectory_id=record.trajectory_id,
        issue=record.issue,
        model=record.model,
        tool_calls=tool_calls,
        useful_tool_calls=useful_calls,
        tool_efficiency=tool_efficiency,
        retry_count=retry_count,
        loop_count=loop_count,
        ask_timeout_hits=ask_timeout_hits,
        guard_denies=guard_denies,
        guard_deny_ratio=guard_deny_ratio,
        wrong_file_edits=wrong_file_edits,
        turns_to_green_ci=turns_to_green_ci,
        composite_score=composite,
        passed=not reasons,
        reasons=tuple(reasons),
    )


def evaluate_trajectories(
    records: Sequence[TrajectoryRecord],
    thresholds: TrajectoryThresholds | None = None,
) -> dict[str, Any]:
    """Score a batch of trajectories and compute aggregate metrics strictly in code."""
    if not records:
        raise EvalLoopError("at least one trajectory record is required")
    scores = [score_trajectory(r, thresholds) for r in records]
    passed = sum(1 for s in scores if s.passed)
    failed = len(scores) - passed
    green_turns = [s.turns_to_green_ci for s in scores if s.turns_to_green_ci is not None]
    mean_eff = sum(s.tool_efficiency for s in scores) / len(scores)
    mean_comp = sum(s.composite_score for s in scores) / len(scores)
    mean_deny = sum(s.guard_deny_ratio for s in scores) / len(scores)
    return {
        "total": len(scores),
        "passed": passed,
        "failed": failed,
        "pass_rate": round(passed / len(scores), 4),
        "mean_tool_efficiency": round(mean_eff, 4),
        "mean_guard_deny_ratio": round(mean_deny, 4),
        "mean_composite_score": round(mean_comp, 4),
        "total_retries": sum(s.retry_count for s in scores),
        "total_loops": sum(s.loop_count for s in scores),
        "total_ask_timeouts": sum(s.ask_timeout_hits for s in scores),
        "total_wrong_file_edits": sum(s.wrong_file_edits for s in scores),
        "mean_turns_to_green_ci": round(sum(green_turns) / len(green_turns), 2) if green_turns else None,
        "trajectories": [s.to_dict() for s in scores],
    }


# -- Gap 18: Failure-to-fixture promotion with fail-closed DLP scrubbing --------------------------------------


def _scrub_dlp(text: str, *, deny: Sequence[localdraft.DenyEntry], label: str) -> str:
    """Scrub text through briefscan DLP, failing closed on any unredactable secret or private data."""
    if not isinstance(text, str):
        raise EvalLoopError(f"{label} must be a string")
    if len(text) > MAX_FIXTURE_INPUT_CHARS:
        raise EvalLoopError(f"{label} exceeds length cap ({MAX_FIXTURE_INPUT_CHARS})")
    try:
        clean = briefscan.redact_text(text, "[REDACTED]", deny)
    except briefscan.Unredactable as exc:
        raise EvalLoopError(
            f"DLP scrub refused {label}: sensitive or unredactable content detected ({type(exc).__name__})"
        ) from None
    rows, _ = briefscan.scan_text(clean, {"N0CALL", "N0TST", "FN31PR"}, deny, markers=False)
    if rows:
        raise EvalLoopError(f"DLP post-check refused {label}: residual sensitive finding remains")
    return clean


_FORBIDDEN_REGEX_ESCAPE_RE = re.compile(r"\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|N\{|[0-7]{1,3})")


def _extract_regex_literal_views(parsed: Sequence[tuple[Any, Any]], label: str) -> list[str]:
    """Flatten safe regex AST nodes into bounded literal string views for DLP scanning.

    Expands SUBPATTERN, small non-negated literal IN classes (<= 4 chars), single-char RANGE,
    ANY, BRANCH arms, and min/finite-max repeat counts up to MAX_PROMOTED_REGEX_FINITE_BOUND,
    capped at MAX_PROMOTED_REGEX_AST_VIEWS total views.
    """
    parser_mod: Any = re._parser  # type: ignore[attr-defined]  # stdlib private module holding AST opcodes
    lit_op = parser_mod.LITERAL
    any_op = parser_mod.ANY
    at_op = parser_mod.AT
    in_op = parser_mod.IN
    range_op = parser_mod.RANGE
    negate_op = parser_mod.NEGATE
    subpattern_op = parser_mod.SUBPATTERN
    branch_op = parser_mod.BRANCH
    repeat_ops = {parser_mod.MAX_REPEAT, parser_mod.MIN_REPEAT, parser_mod.POSSESSIVE_REPEAT}
    max_repeat_sentinel = parser_mod.MAXREPEAT

    def _expand(nodes: Sequence[tuple[Any, Any]], views: list[str]) -> list[str]:
        cur = views
        for op, av in nodes:
            if op == lit_op:
                ch = chr(av)
                cur = [v + ch for v in cur]
            elif op == at_op:
                continue
            elif op == any_op:
                cur = [v + "." for v in cur]
            elif op == subpattern_op:
                cur = _expand(av[3], cur)
            elif op == in_op:
                chars: list[str] = []
                simple = True
                for sub_op, sub_av in av:
                    if sub_op == negate_op:
                        simple = False
                        break
                    if sub_op == lit_op:
                        chars.append(chr(sub_av))
                    elif sub_op == range_op and sub_av[0] == sub_av[1]:
                        chars.append(chr(sub_av[0]))
                    else:
                        simple = False
                        break
                if simple and chars and len(chars) <= 4:
                    nxt: list[str] = []
                    for v in cur:
                        for ch in chars:
                            nxt.append(v + ch)
                            if len(nxt) > MAX_PROMOTED_REGEX_AST_VIEWS:
                                raise EvalLoopError(f"{label} regex exceeds AST literal view cap")
                    cur = nxt
                else:
                    cur = [v + " " for v in cur]
            elif op == branch_op:
                nxt = []
                for arm in av[1]:
                    arm_views = _expand(arm, cur)
                    nxt.extend(arm_views)
                    if len(nxt) > MAX_PROMOTED_REGEX_AST_VIEWS:
                        raise EvalLoopError(f"{label} regex exceeds AST branch expansion cap")
                cur = nxt
            elif op in repeat_ops:
                min_rep, max_rep, body = av
                lo = max(1, min(int(min_rep), MAX_PROMOTED_REGEX_FINITE_BOUND))
                counts = [lo]
                if max_rep != max_repeat_sentinel:
                    hi = max(1, min(int(max_rep), MAX_PROMOTED_REGEX_FINITE_BOUND))
                    if hi != lo:
                        counts.append(hi)
                nxt = []
                for times in counts:
                    branch_cur = cur
                    for _ in range(times):
                        branch_cur = _expand(body, branch_cur)
                    nxt.extend(branch_cur)
                    if len(nxt) > MAX_PROMOTED_REGEX_AST_VIEWS:
                        raise EvalLoopError(f"{label} regex exceeds AST repeat expansion cap")
                cur = nxt
            else:
                cur = [v + " " for v in cur]
        return cur

    return _expand(parsed, [""])


def _scrub_dlp_regex(pattern: str, *, deny: Sequence[localdraft.DenyEntry], label: str) -> str:
    """Validate a promoted regex through DLP fail-closed without mutating regex semantics.

    Rejects hex/unicode/octal escapes, extracts flattened AST literal views via `re._parser`,
    and refuses the pattern whenever briefscan detects any sensitive hit on raw or AST views.
    """
    if not isinstance(pattern, str):
        raise EvalLoopError(f"{label} must be a string")
    if len(pattern) > MAX_PROMOTED_REGEX_CHARS:
        raise EvalLoopError(f"{label} regex exceeds length cap ({MAX_PROMOTED_REGEX_CHARS})")
    if _FORBIDDEN_REGEX_ESCAPE_RE.search(pattern):
        raise EvalLoopError(f"{label} regex must not contain hex, unicode, or octal escapes")
    try:
        re.compile(pattern)
        parsed = re._parser.parse(pattern)  # type: ignore[attr-defined]  # stdlib private AST parser for DLP check
    except re.error as exc:
        raise EvalLoopError(f"invalid {label} regex: {exc}") from None

    ast_views = _extract_regex_literal_views(parsed, label)
    seen: set[str] = set()
    for view in (pattern, *ast_views):
        if view in seen:
            continue
        seen.add(view)
        if any(shape.search(view) for shape in briefscan._HEADER_ONLY):
            raise EvalLoopError(f"DLP scrub refused {label}: sensitive content detected in regex")
        rows, _ = briefscan.scan_text(view, {"N0CALL", "N0TST", "FN31PR"}, deny, markers=False)
        if rows:
            raise EvalLoopError(f"DLP scrub refused {label}: sensitive content detected in regex")
    return pattern


def _validate_safe_regex(pattern: str, label: str) -> None:
    """Reject oversize, invalid, or catastrophic-backtracking regex patterns via closed AST allowlist."""
    if len(pattern) > MAX_PROMOTED_REGEX_CHARS:
        raise EvalLoopError(f"{label} regex exceeds length cap ({MAX_PROMOTED_REGEX_CHARS})")
    try:
        re.compile(pattern)
        parsed = re._parser.parse(pattern)  # type: ignore[attr-defined]  # stdlib private AST parser for ReDoS check
    except re.error as exc:
        raise EvalLoopError(f"invalid {label} regex: {exc}") from None

    parser_mod: Any = re._parser  # type: ignore[attr-defined]  # stdlib private module holding AST opcodes
    repeat_ops = {parser_mod.MAX_REPEAT, parser_mod.MIN_REPEAT, parser_mod.POSSESSIVE_REPEAT}
    max_repeat_sentinel = parser_mod.MAXREPEAT
    branch_op = parser_mod.BRANCH
    subpattern_op = parser_mod.SUBPATTERN
    in_op = parser_mod.IN
    safe_leaf_ops = {parser_mod.LITERAL, parser_mod.NOT_LITERAL, parser_mod.ANY, parser_mod.AT, parser_mod.CATEGORY}
    safe_class_ops = {parser_mod.LITERAL, parser_mod.RANGE, parser_mod.CATEGORY, parser_mod.NEGATE}
    repeat_count = 0

    def _walk(nodes: Sequence[tuple[Any, Any]], in_repeat: bool) -> None:
        nonlocal repeat_count
        for op, av in nodes:
            if op in safe_leaf_ops:
                continue
            if op == in_op:
                for sub_op, _ in av:
                    if sub_op not in safe_class_ops:
                        raise EvalLoopError(f"{label} regex uses disallowed character-class construct (ReDoS guard)")
                continue
            if op in repeat_ops:
                if in_repeat:
                    raise EvalLoopError(f"{label} regex contains nested quantifiers (ReDoS risk)")
                repeat_count += 1
                if repeat_count > MAX_PROMOTED_REGEX_REPEATS:
                    raise EvalLoopError(
                        f"{label} regex exceeds repeat count cap ({MAX_PROMOTED_REGEX_REPEATS}) (ReDoS risk)"
                    )
                min_rep, max_rep, body = av
                if min_rep > MAX_PROMOTED_REGEX_FINITE_BOUND or (
                    max_rep != max_repeat_sentinel and max_rep > MAX_PROMOTED_REGEX_FINITE_BOUND
                ):
                    raise EvalLoopError(
                        f"{label} regex exceeds finite repeat bound ({MAX_PROMOTED_REGEX_FINITE_BOUND}) (ReDoS risk)"
                    )
                _walk(body, True)
                continue
            if op == subpattern_op:
                _walk(av[3], in_repeat)
                continue
            if op == branch_op:
                if in_repeat:
                    raise EvalLoopError(f"{label} regex contains alternation inside a quantifier (ReDoS risk)")
                for branch in av[1]:
                    _walk(branch, in_repeat)
                continue
            raise EvalLoopError(
                f"{label} regex uses disallowed construct {op!s} "
                "(lookarounds, atomic groups, and backreferences refused)"
            )

    _walk(parsed, False)


def promote_failure_to_fixture(
    *,
    fixture_id: str,
    task: str,
    raw_input: str,
    facts: Sequence[str],
    wrong_output: str = "",
    forbidden: Sequence[str] = (),
    max_chars: int = 1200,
    required_format: str = "any",
    source_ref: str = "",
    deny: Sequence[localdraft.DenyEntry] = (),
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Promote a failed run or guard misfire into a DLP-scrubbed, schema-valid versioned fixture.

    Fail closed: if any text field holds an unredactable secret, private host/IP, callsign,
    grid square, or configured deny-list value, promotion is refused with `EvalLoopError`.
    """
    if not _FIXTURE_ID_RE.fullmatch(fixture_id):
        raise EvalLoopError("fixture_id must match '<task-dir>/<slug>' (lowercase ASCII, no traversal)")
    clean_id = _scrub_dlp(fixture_id, deny=deny, label="fixture_id")
    if clean_id != fixture_id:
        raise EvalLoopError("DLP scrub refused fixture_id: sensitive content detected")
    if task not in localeval.TASKS:
        raise EvalLoopError(f"unknown safo-eval task {task!r}")
    facts_seq = _reject_bare_string_seq(facts, "facts")
    forbidden_seq = _reject_bare_string_seq(forbidden, "forbidden")
    if not facts_seq or len(facts_seq) > MAX_FIXTURE_FACTS:
        raise EvalLoopError(f"facts must contain 1..{MAX_FIXTURE_FACTS} items")
    max_c = _strict_int(max_chars, "max_chars", minimum=16, maximum=MAX_FIXTURE_INPUT_CHARS)
    if not isinstance(required_format, str):
        raise EvalLoopError("required_format must be a string")
    if required_format not in ("any", "json", "json-object") and not required_format.startswith("regex:"):
        raise EvalLoopError(f"invalid required_format {required_format!r}")
    clean_required_format = required_format
    if required_format.startswith("regex:"):
        raw_pat = required_format[len("regex:") :]
        _validate_safe_regex(raw_pat, "required_format")
        scrubbed_req_pat = _scrub_dlp_regex(raw_pat, deny=deny, label="required_format")
        clean_required_format = f"regex:{scrubbed_req_pat}"

    clean_input = _scrub_dlp(raw_input, deny=deny, label="input")
    if not clean_input.strip():
        raise EvalLoopError("promoted fixture input must be non-empty")

    clean_facts: list[str] = []
    for idx, fact in enumerate(facts_seq, 1):
        scrubbed = _scrub_dlp(fact, deny=deny, label=f"facts[{idx}]").strip()
        if not scrubbed:
            raise EvalLoopError(f"facts[{idx}] must be non-empty")
        clean_facts.append(scrubbed)

    clean_wrong: list[str] = []
    if wrong_output:
        clean_wrong.append(_scrub_dlp(wrong_output, deny=deny, label="wrong_output"))

    clean_forbidden: list[str] = []
    for idx, pat in enumerate(forbidden_seq, 1):
        _validate_safe_regex(pat, f"forbidden[{idx}]")
        scrubbed_pat = _scrub_dlp_regex(pat, deny=deny, label=f"forbidden[{idx}]")
        clean_forbidden.append(scrubbed_pat)

    clean_source = _scrub_dlp(source_ref, deny=deny, label="source_ref") if source_ref else ""
    stamp = (now or dt.datetime.now(dt.UTC)).astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    doc: dict[str, Any] = {
        "format": PROMOTED_FIXTURE_FORMAT,
        "id": clean_id,
        "task": task,
        "input": clean_input,
        "facts": clean_facts,
        "forbidden": clean_forbidden,
        "max_chars": max_c,
        "required_format": clean_required_format,
        "wrong": clean_wrong,
        "promoted_at": stamp,
        "source_ref": clean_source,
        "dlp_scrubbed": True,
    }
    doc["fixture_sha256"] = _canonical_sha256(doc, exclude_key="fixture_sha256")
    return doc


def write_promoted_fixture(path: Path, fixture_doc: Mapping[str, Any], *, overwrite: bool = False) -> None:
    """Write a promoted fixture atomically (0600, O_NOFOLLOW, no-clobber by default)."""
    if fixture_doc.get("format") != PROMOTED_FIXTURE_FORMAT or fixture_doc.get("dlp_scrubbed") is not True:
        raise EvalLoopError("refusing to write unverified or unscrubbed fixture")
    expected = fixture_doc.get("fixture_sha256")
    if (
        not isinstance(expected, str)
        or not _SHA256_RE.fullmatch(expected)
        or not hmac.compare_digest(expected, _canonical_sha256(fixture_doc, exclude_key="fixture_sha256"))
    ):
        raise EvalLoopError("promoted fixture digest check failed")
    payload = json.dumps(fixture_doc, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n"
    try:
        eval_diff.write_text_private(path, payload, overwrite=overwrite)
    except eval_diff.EvalDiffError as exc:
        raise EvalLoopError(str(exc)) from None


# -- Gap 20: Review queue with failure-taxonomy tags & SHA-256 calibration integrity --------------------------


def _item_output_sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def build_review_queue(
    runs: Sequence[Mapping[str, Any]],
    *,
    runs_sha256: str,
    max_items: int = 100,
    include_passed: bool = True,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Create a sealed SHA-256 review queue bound to `runs_sha256`."""
    if not isinstance(runs_sha256, str) or not _SHA256_RE.fullmatch(runs_sha256):
        raise EvalLoopError("runs_sha256 must be a 64-char lowercase hex SHA-256")
    limit = _strict_int(max_items, "max_items", minimum=1, maximum=MAX_QUEUE_ITEMS)
    items: list[dict[str, Any]] = []
    for idx, run in enumerate(runs):
        if len(items) >= limit:
            break
        if run.get("status") != "ok":
            continue
        score = run.get("score")
        passed = bool(isinstance(score, Mapping) and score.get("passed") is True)
        if not include_passed and passed:
            continue
        output_text = run.get("output")
        if not isinstance(output_text, str):
            continue
        rid = localeval.run_id(idx, dict(run))
        clipped = output_text[:MAX_FIXTURE_INPUT_CHARS]
        items.append(
            {
                "id": rid,
                "task": _clean_str(run.get("task"), 64) or "unknown",
                "model": _clean_str(run.get("model"), 128) or "unknown",
                "fixture": _clean_str(run.get("fixture"), 128) or f"fixture-{idx}",
                "scored_passed": passed,
                "output": clipped,
                "output_sha256": _item_output_sha(clipped),
                "verdict": "",
                "tags": [],
                "note": "",
                "reviewed_at": "",
            }
        )
    stamp = (now or dt.datetime.now(dt.UTC)).astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc: dict[str, Any] = {
        "format": REVIEW_QUEUE_FORMAT,
        "runs_sha256": runs_sha256,
        "created_at": stamp,
        "taxonomy": list(FAILURE_TAXONOMY),
        "items": items,
    }
    doc["queue_sha256"] = _canonical_sha256(doc, exclude_key="queue_sha256")
    return doc


def verify_review_queue(
    doc: Any,
    *,
    expected_runs_sha256: str | None = None,
) -> dict[str, Any]:
    """Fail-closed integrity verification for a review queue document."""
    if not isinstance(doc, Mapping):
        raise EvalLoopError("review queue must be a JSON object")
    allowed = {"format", "runs_sha256", "created_at", "taxonomy", "items", "queue_sha256"}
    if set(doc) != allowed:
        raise EvalLoopError("review queue has missing or unknown top-level fields")
    if doc["format"] != REVIEW_QUEUE_FORMAT:
        raise EvalLoopError(f"review queue format must be {REVIEW_QUEUE_FORMAT!r}")
    runs_sha = doc["runs_sha256"]
    if not isinstance(runs_sha, str) or not _SHA256_RE.fullmatch(runs_sha):
        raise EvalLoopError("review queue has invalid runs_sha256")
    if expected_runs_sha256 is not None and not hmac.compare_digest(runs_sha, expected_runs_sha256):
        raise EvalLoopError("review queue runs_sha256 does not match the runs file")
    expected_digest = doc["queue_sha256"]
    if (
        not isinstance(expected_digest, str)
        or not _SHA256_RE.fullmatch(expected_digest)
        or not hmac.compare_digest(expected_digest, _canonical_sha256(doc, exclude_key="queue_sha256"))
    ):
        raise EvalLoopError("review queue SHA-256 integrity check failed")
    if doc["taxonomy"] != list(FAILURE_TAXONOMY):
        raise EvalLoopError("review queue taxonomy does not match canonical taxonomy")
    if not isinstance(doc["created_at"], str):
        raise EvalLoopError("review queue created_at must be a string")
    items = doc["items"]
    if not isinstance(items, list) or len(items) > MAX_QUEUE_ITEMS:
        raise EvalLoopError("review queue items must be a bounded list")

    item_keys = {
        "id",
        "task",
        "model",
        "fixture",
        "scored_passed",
        "output",
        "output_sha256",
        "verdict",
        "tags",
        "note",
        "reviewed_at",
    }
    seen: set[str] = set()
    tag_counts: dict[str, int] = dict.fromkeys(FAILURE_TAXONOMY, 0)
    ok_count = wrong_count = pending_count = 0
    for idx, item in enumerate(items, 1):
        if not isinstance(item, Mapping) or set(item) != item_keys:
            raise EvalLoopError(f"review queue item {idx} has malformed shape")
        iid = item["id"]
        if not isinstance(iid, str) or not iid or iid in seen:
            raise EvalLoopError(f"review queue item {idx} has missing or duplicate id")
        if type(item["scored_passed"]) is not bool:
            raise EvalLoopError(f"review queue item {iid!r} scored_passed must be a boolean")
        for str_key in ("task", "model", "fixture", "note", "reviewed_at"):
            if not isinstance(item[str_key], str):
                raise EvalLoopError(f"review queue item {iid!r} {str_key} must be a string")
        seen.add(iid)
        out_text = item["output"]
        out_sha = item["output_sha256"]
        if (
            not isinstance(out_text, str)
            or not isinstance(out_sha, str)
            or not _SHA256_RE.fullmatch(out_sha)
            or not hmac.compare_digest(out_sha, _item_output_sha(out_text))
        ):
            raise EvalLoopError(f"review queue item {iid!r} output_sha256 mismatch")
        verdict = item["verdict"]
        tags = item["tags"]
        if verdict not in ("", "ok", "wrong"):
            raise EvalLoopError(f"review queue item {iid!r} has invalid verdict")
        if not isinstance(tags, list) or not all(isinstance(t, str) and t in FAILURE_TAXONOMY for t in tags):
            raise EvalLoopError(f"review queue item {iid!r} has invalid failure-taxonomy tags")
        if verdict == "wrong" and not tags:
            raise EvalLoopError(f"review queue item {iid!r} marked wrong must include at least one taxonomy tag")
        if verdict == "ok" and tags:
            raise EvalLoopError(f"review queue item {iid!r} marked ok must not carry failure tags")
        if verdict == "ok":
            ok_count += 1
        elif verdict == "wrong":
            wrong_count += 1
            for tag in tags:
                tag_counts[tag] += 1
        else:
            pending_count += 1
    return {
        "total": len(items),
        "judged": ok_count + wrong_count,
        "ok": ok_count,
        "wrong": wrong_count,
        "pending": pending_count,
        "tag_counts": tag_counts,
        "queue_sha256": expected_digest,
        "runs_sha256": runs_sha,
    }


def record_review_verdict(
    queue_doc: Mapping[str, Any],
    item_id: str,
    *,
    verdict: str,
    tags: Sequence[str] = (),
    note: str = "",
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Record one human verdict + failure-taxonomy tags and re-seal `queue_sha256`."""
    verify_review_queue(queue_doc)
    if verdict not in ("ok", "wrong"):
        raise EvalLoopError("verdict must be 'ok' or 'wrong'")
    tags_seq = _reject_bare_string_seq(tags, "tags")
    if not all(isinstance(t, str) for t in tags_seq):
        raise EvalLoopError("failure-taxonomy tags must be strings")
    norm_tags = tuple(dict.fromkeys(t.strip() for t in tags_seq if t.strip()))
    bad_tags = [t for t in norm_tags if t not in FAILURE_TAXONOMY]
    if bad_tags:
        raise EvalLoopError(f"unknown failure-taxonomy tags: {', '.join(bad_tags)}")
    if verdict == "wrong" and not norm_tags:
        raise EvalLoopError("a 'wrong' verdict requires at least one failure-taxonomy tag")
    if verdict == "ok" and norm_tags:
        raise EvalLoopError("an 'ok' verdict cannot carry failure-taxonomy tags")
    clean_note = _clean_str(note, MAX_NOTE_CHARS)
    stamp = (now or dt.datetime.now(dt.UTC)).astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    updated_items: list[dict[str, Any]] = []
    found = False
    for raw_item in queue_doc["items"]:
        item = dict(raw_item)
        if item["id"] == item_id:
            found = True
            item["verdict"] = verdict
            item["tags"] = list(norm_tags)
            item["note"] = clean_note
            item["reviewed_at"] = stamp
        updated_items.append(item)
    if not found:
        raise EvalLoopError(f"review queue item {item_id!r} not found")

    new_doc: dict[str, Any] = {
        "format": REVIEW_QUEUE_FORMAT,
        "runs_sha256": queue_doc["runs_sha256"],
        "created_at": queue_doc["created_at"],
        "taxonomy": list(FAILURE_TAXONOMY),
        "items": updated_items,
    }
    new_doc["queue_sha256"] = _canonical_sha256(new_doc, exclude_key="queue_sha256")
    return new_doc


def run_interactive_review(
    queue_doc: Mapping[str, Any],
    *,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], None] = print,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Run an interactive terminal review loop over unjudged items, preserving SHA-256 integrity."""
    verify_review_queue(queue_doc)
    current: dict[str, Any] = json.loads(json.dumps(queue_doc))
    pending = [item for item in current["items"] if not item["verdict"]]
    if not pending:
        output_fn("review queue: no pending items")
        return current

    output_fn(f"review queue: {len(pending)} pending item(s). Taxonomy: {', '.join(FAILURE_TAXONOMY)}")
    for item in pending:
        output_fn(f"\n[{item['id']}] {item['task']} / {item['model']} ({item['fixture']})")
        preview = _clean_str(item["output"], 240)
        output_fn(f"  output: {preview}")
        while True:
            try:
                raw_cmd = input_fn("verdict (ok | wrong <tags> [note] | skip | quit): ").strip()
            except EOFError:
                return current
            if not raw_cmd or raw_cmd == "skip":
                break
            if raw_cmd in ("quit", "q"):
                return current
            if raw_cmd == "ok":
                current = record_review_verdict(current, item["id"], verdict="ok", now=now)
                break
            if raw_cmd.startswith("wrong "):
                rest = raw_cmd[len("wrong ") :].strip()
                tag_part, _, note_part = rest.partition(" ")
                tags = [t.strip() for t in tag_part.split(",") if t.strip()]
                try:
                    current = record_review_verdict(
                        current,
                        item["id"],
                        verdict="wrong",
                        tags=tags,
                        note=note_part.strip(),
                        now=now,
                    )
                    break
                except EvalLoopError as exc:
                    output_fn(f"invalid entry: {exc}")
                    continue
            output_fn("enter 'ok', 'wrong <tag1,tag2> [note]', 'skip', or 'quit'")
    return current


def load_review_queue(path: Path, *, expected_runs_sha256: str | None = None) -> dict[str, Any]:
    """Load and verify a review queue file safely via O_NOFOLLOW."""
    abs_path = _resolve_safe_input_path(path, "review queue path")
    try:
        raw = open_safe_regular(abs_path, max_bytes=MAX_QUEUE_BYTES, allow_missing=False)
    except ConfigError as exc:
        raise EvalLoopError(str(exc)) from None
    if raw is None:
        raise EvalLoopError("review queue file not found")
    try:
        doc = bounded.loads(raw, MAX_QUEUE_BYTES)
    except (ValueError, UnicodeError) as exc:
        raise EvalLoopError(f"invalid review queue JSON: {exc}") from None
    verify_review_queue(doc, expected_runs_sha256=expected_runs_sha256)
    return dict(doc)


def save_review_queue(path: Path, queue_doc: Mapping[str, Any], *, overwrite: bool = True) -> None:
    """Verify and atomically write a review queue (mode 0600, O_NOFOLLOW)."""
    verify_review_queue(queue_doc)
    payload = json.dumps(queue_doc, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n"
    try:
        eval_diff.write_text_private(path, payload, overwrite=overwrite)
    except eval_diff.EvalDiffError as exc:
        raise EvalLoopError(str(exc)) from None


# -- CLI entrypoint -------------------------------------------------------------------------------------------


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m safo.eval_loop",
        description="Tier-0 closed-loop trajectory scoring, DLP failure promotion, and review queue.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    tr = sub.add_parser("trajectory", help="score multi-step agent trajectories deterministically")
    tr.add_argument("--input", required=True, type=Path, help="trajectory JSON or JSONL path")
    tr.add_argument("--min-efficiency", type=float, default=0.70)
    tr.add_argument("--max-retries", type=int, default=3)
    tr.add_argument("--max-loops", type=int, default=1)
    tr.add_argument("--max-ask-timeouts", type=int, default=0)
    tr.add_argument("--max-guard-deny-ratio", type=float, default=0.25)
    tr.add_argument("--max-wrong-files", type=int, default=0)
    tr.add_argument("--require-green-ci", action="store_true")
    tr.add_argument("--json", dest="as_json", action="store_true")

    pr = sub.add_parser("promote", help="DLP-scrub and promote a failed run into a versioned fixture")
    pr.add_argument("--id", required=True, dest="fixture_id", help="fixture id (<task>/<slug>)")
    pr.add_argument("--task", required=True, choices=localeval.TASKS)
    pr.add_argument("--input-file", required=True, type=Path, help="file containing raw input text to scrub")
    pr.add_argument("--fact", action="append", required=True, dest="facts", help="required fact (repeatable)")
    pr.add_argument("--wrong-file", type=Path, default=None, help="optional file with known-wrong output")
    pr.add_argument("--required-format", default="any", help="fixture required_format (any|json|json-object|regex:...)")
    pr.add_argument("--forbidden", action="append", default=[], help="forbidden regex pattern (repeatable)")
    pr.add_argument("--deny-file", type=Path, default=None, help="optional DLP deny-list file")
    pr.add_argument("--out", required=True, type=Path, help="output fixture JSON path")
    pr.add_argument("--overwrite", action="store_true")
    pr.add_argument("--json", dest="as_json", action="store_true")

    rv = sub.add_parser("review", help="init, inspect, or judge a SHA-256 sealed review queue")
    rv.add_argument("--queue", required=True, type=Path, help="review queue JSON path")
    rv.add_argument("--runs", type=Path, default=None, help="runs.jsonl to initialize or bind against")
    rv.add_argument("--item", default="", help="item id to record a single verdict non-interactively")
    rv.add_argument("--verdict", choices=("ok", "wrong"), default=None)
    rv.add_argument("--tags", default="", help="comma-separated failure-taxonomy tags for --verdict wrong")
    rv.add_argument("--note", default="", help="optional short review note")
    rv.add_argument("--interactive", action="store_true", help="run interactive terminal review loop")
    rv.add_argument("--json", dest="as_json", action="store_true")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "trajectory":
            records = load_trajectories(args.input)
            thresholds = TrajectoryThresholds(
                min_tool_efficiency=args.min_efficiency,
                max_retries=args.max_retries,
                max_loops=args.max_loops,
                max_ask_timeouts=args.max_ask_timeouts,
                max_guard_deny_ratio=args.max_guard_deny_ratio,
                max_wrong_file_edits=args.max_wrong_files,
                require_green_ci=bool(args.require_green_ci),
            )
            result = evaluate_trajectories(records, thresholds)
            ok = result["failed"] == 0
            if args.as_json:
                output.write(sys.stdout, format_json_payload("safo-eval trajectory", result, ok=ok))
            else:
                output.write(
                    sys.stdout,
                    f"trajectories: {result['passed']}/{result['total']} passed "
                    f"(efficiency={result['mean_tool_efficiency']:.2f}, "
                    f"deny_ratio={result['mean_guard_deny_ratio']:.2f}, "
                    f"retries={result['total_retries']}, loops={result['total_loops']})",
                )
            return 0 if ok else 1

        if args.cmd == "promote":
            deny_env = dict(os.environ)
            if args.deny_file is not None:
                deny_path = _resolve_safe_input_path(args.deny_file, "deny_file")
                deny_env["SAFO_DRAFT_DENY_FILE"] = str(deny_path)
            try:
                deny_entries = localdraft.load_deny(deny_env, sys.stderr)
            except localdraft.Failure as exc:
                raise EvalLoopError(f"cannot load DLP deny list: {exc}") from None
            raw_in_bytes = open_safe_regular(
                _resolve_safe_input_path(args.input_file, "input_file"),
                max_bytes=MAX_FIXTURE_INPUT_CHARS,
                allow_missing=False,
            )
            if raw_in_bytes is None:
                raise EvalLoopError("input file not found")
            wrong_text = ""
            if args.wrong_file is not None:
                w_bytes = open_safe_regular(
                    _resolve_safe_input_path(args.wrong_file, "wrong_file"),
                    max_bytes=MAX_FIXTURE_INPUT_CHARS,
                    allow_missing=False,
                )
                if w_bytes is None:
                    raise EvalLoopError("wrong-output file not found")
                wrong_text = w_bytes.decode("utf-8")
            doc = promote_failure_to_fixture(
                fixture_id=args.fixture_id,
                task=args.task,
                raw_input=raw_in_bytes.decode("utf-8"),
                facts=args.facts,
                wrong_output=wrong_text,
                forbidden=args.forbidden,
                required_format=args.required_format,
                deny=deny_entries,
            )
            write_promoted_fixture(args.out, doc, overwrite=bool(args.overwrite))
            if args.as_json:
                output.write(
                    sys.stdout,
                    format_json_payload(
                        "safo-eval promote",
                        {"path": str(args.out), "id": doc["id"], "fixture_sha256": doc["fixture_sha256"]},
                        ok=True,
                    ),
                )
            else:
                output.write(sys.stdout, f"promoted fixture {doc['id']} -> {args.out} ({doc['fixture_sha256'][:16]})")
            return 0

        if args.cmd == "review":
            queue_path = _resolve_safe_input_path(args.queue, "queue path")
            if args.runs is not None and not queue_path.exists() and not queue_path.is_symlink():
                runs_path = _resolve_safe_input_path(args.runs, "runs path")
                raw_runs = open_safe_regular(runs_path, max_bytes=MAX_QUEUE_BYTES, allow_missing=False)
                if raw_runs is None:
                    raise EvalLoopError("runs file not found")
                runs_sha = hashlib.sha256(raw_runs).hexdigest()
                rows = [bounded.loads(ln, 1_048_576) for ln in raw_runs.decode("utf-8").splitlines() if ln.strip()]
                queue_doc = build_review_queue(rows, runs_sha256=runs_sha)
                save_review_queue(queue_path, queue_doc, overwrite=False)
            else:
                expected_sha: str | None = None
                if args.runs is not None:
                    runs_path = _resolve_safe_input_path(args.runs, "runs path")
                    raw_runs = open_safe_regular(runs_path, max_bytes=MAX_QUEUE_BYTES, allow_missing=False)
                    if raw_runs is None:
                        raise EvalLoopError("runs file not found")
                    expected_sha = hashlib.sha256(raw_runs).hexdigest()
                queue_doc = load_review_queue(queue_path, expected_runs_sha256=expected_sha)

            if args.item:
                if args.verdict is None:
                    raise EvalLoopError("--item requires --verdict")
                tags = [t.strip() for t in args.tags.split(",") if t.strip()]
                queue_doc = record_review_verdict(queue_doc, args.item, verdict=args.verdict, tags=tags, note=args.note)
                save_review_queue(args.queue, queue_doc, overwrite=True)
            elif args.interactive:
                queue_doc = run_interactive_review(queue_doc)
                save_review_queue(args.queue, queue_doc, overwrite=True)

            summary = verify_review_queue(queue_doc)
            if args.as_json:
                output.write(sys.stdout, format_json_payload("safo-eval review", summary, ok=True))
            else:
                output.write(
                    sys.stdout,
                    f"review queue: judged={summary['judged']}/{summary['total']} "
                    f"ok={summary['ok']} wrong={summary['wrong']} pending={summary['pending']}",
                )
            return 0
    except (EvalLoopError, ConfigError, UnicodeError, ValueError) as exc:
        output.write(sys.stderr, f"safo-eval-loop: {exc}")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
