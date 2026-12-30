# SPDX-License-Identifier: Apache-2.0
"""Offline guard-capture replay gate CLI (#1306, Gap 17).

Replays sanitized `guardcapture` / replay-fixture JSONL corpora deterministically offline against
current SAFO guard surfaces (`rmguard`, `briefscan`, `instrscan`, `dispatch`) to quantify
false-positive and false-negative deltas on demand or in CI workflows.

Exit codes:
- 0: replay passed within configured false-positive/false-negative floors and baseline delta.
- 1: regression detected (FP, FN, rule drift, baseline coverage loss, or below min-cases floor).
- 2: malformed, symlinked, oversize, tampered, or unsanitized corpus/baseline (fail closed).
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
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from safo import agentsfile, bounded, briefscan, dlp_policy, eval_diff, hooks, instrscan, output, rmguard
from safo.errors import ConfigError
from safo.trace import format_json_payload, open_safe_regular

REPLAY_REPORT_FORMAT = "safo-replay-report-1"
SURFACES: tuple[str, ...] = ("rmguard", "briefscan", "instrscan", "dispatch")
VERDICTS: tuple[str, ...] = ("allow", "warn", "deny")
OUTCOME_STATUSES: frozenset[str] = frozenset(
    {"pass", "false_positive", "false_negative", "rule_drift", "skipped_omitted"}
)

MAX_CORPUS_BYTES = 8 * 1024 * 1024
MAX_RECORDS = 5_000
MAX_TEXT_CHARS = 65_536
SYNTHETIC_HOME = "/home/user"
SYNTHETIC_CWD = "/home/user/work/repo"

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_RULE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/ -]{0,63}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")

_RECORD_KEYS = frozenset(
    {
        "id",
        "ts",
        "surface",
        "tool",
        "verdict",
        "expected_verdict",
        "rule",
        "expected_rules",
        "text",
        "text_omitted",
        "command",
        "cwd",
        "home",
        "model",
        "prompt",
        "subagent_type",
        "data_class",
        "local_reachable",
        "client",
        "mode",
        "note",
    }
)


class ReplayGateError(ConfigError):
    """Malformed, untrusted, symlinked, oversize, or unsanitized replay input (exit 2)."""


@dataclass(frozen=True)
class ReplayFixture:
    record_id: str
    surface: str
    expected_verdict: str
    expected_rules: tuple[str, ...]
    text: str
    text_omitted: str = ""
    cwd: str = SYNTHETIC_CWD
    home: str = SYNTHETIC_HOME
    model: str = "sonnet"
    subagent_type: str = "implementer"
    data_class: str = "public"
    local_reachable: bool = True
    client: str = "claude-code"
    mode: str = "block"


@dataclass(frozen=True)
class ReplayOutcome:
    record_id: str
    surface: str
    expected_verdict: str
    actual_verdict: str
    expected_rules: tuple[str, ...]
    actual_rules: tuple[str, ...]
    status: str  # "pass" | "false_positive" | "false_negative" | "rule_drift" | "skipped_omitted"
    reason: str = ""
    fixture_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.record_id,
            "surface": self.surface,
            "expected_verdict": self.expected_verdict,
            "actual_verdict": self.actual_verdict,
            "expected_rules": list(self.expected_rules),
            "actual_rules": list(self.actual_rules),
            "status": self.status,
            "reason": self.reason,
            "fixture_sha256": self.fixture_sha256,
        }


def fixture_sha256(fx: ReplayFixture) -> str:
    """Deterministic SHA-256 digest over a fixture's canonical identity, inputs, and expectations."""
    canonical = {
        "record_id": fx.record_id,
        "surface": fx.surface,
        "expected_verdict": fx.expected_verdict,
        "expected_rules": list(fx.expected_rules),
        "text": fx.text,
        "text_omitted": fx.text_omitted,
        "cwd": fx.cwd,
        "home": fx.home,
        "model": fx.model,
        "subagent_type": fx.subagent_type,
        "data_class": fx.data_class,
        "local_reachable": fx.local_reachable,
        "client": fx.client,
        "mode": fx.mode,
    }
    raw = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode(
        "utf-8"
    )
    return hashlib.sha256(raw).hexdigest()


SurfaceEvaluator = Callable[[ReplayFixture], tuple[str, tuple[str, ...]]]


def synthetic_agents_doc() -> agentsfile.AgentsFile:
    """Self-contained offline synthetic AgentsFile so replay never reads host config."""
    return agentsfile.AgentsFile(
        agents=(
            agentsfile.Agent(
                id="claude-sonnet",
                name="Claude Sonnet",
                kind="claude",
                role="implementer",
                model="sonnet",
                approval_required=False,
            ),
            agentsfile.Agent(
                id="claude-haiku",
                name="Claude Haiku",
                kind="claude",
                role="mechanical",
                model="haiku",
                approval_required=False,
            ),
            agentsfile.Agent(
                id="claude-opus",
                name="Claude Opus",
                kind="claude",
                role="architect",
                model="opus",
                approval_required=True,
            ),
            agentsfile.Agent(
                id="ollama-local",
                name="Local Ollama",
                kind="ollama",
                role="local",
                endpoints=(
                    agentsfile.Endpoint(
                        id="local-a",
                        url="http://127.0.0.1:9",
                        roles=("general",),
                        models=("small-local",),
                        num_ctx_max=8192,
                        think=False,
                    ),
                ),
            ),
        ),
        shapes=(),
        thresholds=(),
        rules_of_thumb=(),
        hooks=agentsfile.Hooks(
            approval_token="SYNTHETIC-APPROVAL-TOKEN",  # noqa: S106 - synthetic test fixture token
            tracking_exempt_repos=("example/public-repo",),
        ),
        repos=(
            agentsfile.RepoSetting("example/public-repo", stage="development", listed=True, data_class="public"),
            agentsfile.RepoSetting("example/private-repo", stage="development", listed=True, data_class="private"),
        ),
        dlp=dlp_policy.DlpPolicy(),
    )


def _infer_surface(row: Mapping[str, Any]) -> str:
    raw = row.get("surface")
    if isinstance(raw, str) and raw:
        if raw not in SURFACES:
            raise ReplayGateError(f"unknown replay surface {raw!r}")
        return raw
    raw_tool = row.get("tool", "")
    if not isinstance(raw_tool, str):
        raise ReplayGateError("replay record 'tool' must be a string")
    tool = raw_tool.strip().lower()
    if tool in ("bash", "rmguard"):
        return "rmguard"
    if tool in ("agent", "task", "dispatch"):
        return "dispatch"
    if tool in ("briefscan", "brief"):
        return "briefscan"
    if tool in ("instrscan", "instruction"):
        return "instrscan"
    raise ReplayGateError("replay record must specify 'surface' or a recognized 'tool'")


def _check_safe_id(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise ReplayGateError(f"{label} must be a non-empty safe identifier")
    return value


def _check_sanitized_text(text: str, surface: str) -> None:
    """Reject raw unredacted secrets/private data in fixtures for non-briefscan surfaces."""
    if surface == "briefscan":
        return
    rows, _ = briefscan.scan_text(text, {"N0CALL", "N0TST", "FN31PR"}, (), markers=False)
    if rows:
        kinds = sorted({kind for _, kind, _ in rows})
        raise ReplayGateError(
            f"unsanitized replay fixture detected ({', '.join(kinds[:4])}); scrub through DLP before replay"
        )


def parse_replay_record(row: Any, *, verify_sanitized: bool = True) -> ReplayFixture:
    """Strictly parse one sanitized guard-capture or replay fixture record."""
    if not isinstance(row, Mapping):
        raise ReplayGateError("replay record must be a JSON object")
    unknown = set(row) - _RECORD_KEYS
    if unknown:
        raise ReplayGateError(f"replay record contains unknown fields: {', '.join(sorted(map(str, unknown))[:8])}")
    rid = _check_safe_id(row.get("id"), "id")
    surface = _infer_surface(row)

    raw_verdict = row.get("expected_verdict", row.get("verdict"))
    if not isinstance(raw_verdict, str) or raw_verdict not in VERDICTS:
        raise ReplayGateError(f"replay record {rid!r} has invalid expected_verdict")

    expected_rules: list[str] = []
    if "expected_rules" in row and row["expected_rules"] is not None:
        raw_rules = row["expected_rules"]
        if not isinstance(raw_rules, list) or len(raw_rules) > 32:
            raise ReplayGateError(f"replay record {rid!r} expected_rules must be a bounded list")
        for r in raw_rules:
            if not isinstance(r, str) or not _RULE_RE.fullmatch(r):
                raise ReplayGateError(f"replay record {rid!r} has invalid rule name")
            expected_rules.append(r)
    elif isinstance(row.get("rule"), str) and row["rule"].strip():
        rule_val = row["rule"].strip()
        if not _RULE_RE.fullmatch(rule_val):
            raise ReplayGateError(f"replay record {rid!r} has invalid rule name")
        expected_rules.append(rule_val)

    text_omitted = ""
    if row.get("text_omitted") is not None:
        if not isinstance(row["text_omitted"], str) or _CTRL_RE.search(row["text_omitted"]):
            raise ReplayGateError(f"replay record {rid!r} has invalid text_omitted")
        text_omitted = row["text_omitted"].strip()[:64]

    raw_text = row.get("text")
    if raw_text is None:
        raw_text = row.get("command") if surface == "rmguard" else row.get("prompt")
    if raw_text is None:
        if text_omitted:
            text = ""
        else:
            raise ReplayGateError(f"replay record {rid!r} missing 'text' (or 'command'/'prompt')")
    elif not isinstance(raw_text, str) or len(raw_text) > MAX_TEXT_CHARS:
        raise ReplayGateError(f"replay record {rid!r} text must be a bounded string")
    else:
        text = raw_text

    if text and text_omitted:
        raise ReplayGateError(f"replay record {rid!r} cannot specify both non-empty 'text' and 'text_omitted'")

    if verify_sanitized and text:
        _check_sanitized_text(text, surface)

    def _opt_str(key: str, default: str) -> str:
        val = row.get(key, default)
        if not isinstance(val, str):
            raise ReplayGateError(f"replay record {rid!r} {key} must be a string")
        return val

    cwd = _opt_str("cwd", SYNTHETIC_CWD)
    home = _opt_str("home", SYNTHETIC_HOME)
    for path_val, label in ((cwd, "cwd"), (home, "home")):
        if (
            not path_val.startswith("/")
            or "\\" in path_val
            or _CTRL_RE.search(path_val)
            or len(path_val) > 256
            or ".." in Path(path_val).parts
        ):
            raise ReplayGateError(f"replay record {rid!r} has invalid {label}")

    model = _opt_str("model", "sonnet")
    if _CTRL_RE.search(model) or len(model) > 128 or any(unicodedata.category(ch) == "Cf" for ch in model):
        raise ReplayGateError(f"replay record {rid!r} has invalid model")
    subagent_type = _opt_str("subagent_type", "implementer")
    if _CTRL_RE.search(subagent_type) or len(subagent_type) > 64:
        raise ReplayGateError(f"replay record {rid!r} has invalid subagent_type")
    data_class = _opt_str("data_class", "public")
    if data_class not in ("public", "internal", "private", "sensitive"):
        raise ReplayGateError(f"replay record {rid!r} has invalid data_class")
    local_reachable = row.get("local_reachable", True)
    if type(local_reachable) is not bool:
        raise ReplayGateError(f"replay record {rid!r} local_reachable must be a boolean")
    client = _opt_str("client", "claude-code")
    if client not in ("claude-code", "antigravity-cli"):
        raise ReplayGateError(f"replay record {rid!r} has invalid client")
    mode = _opt_str("mode", "block")
    if mode not in ("block", "warn"):
        raise ReplayGateError(f"replay record {rid!r} has invalid mode")

    return ReplayFixture(
        record_id=rid,
        surface=surface,
        expected_verdict=raw_verdict,
        expected_rules=tuple(expected_rules),
        text=text,
        text_omitted=text_omitted,
        cwd=cwd,
        home=home,
        model=model,
        subagent_type=subagent_type,
        data_class=data_class,
        local_reachable=local_reachable,
        client=client,
        mode=mode,
    )


def load_replay_corpus(path: Path, *, verify_sanitized: bool = True) -> list[ReplayFixture]:
    """Load a sanitized guard-capture / replay JSONL corpus safely via O_NOFOLLOW."""
    abs_path = path if path.is_absolute() else Path(os.path.abspath(path))
    if ".." in path.parts:
        raise ReplayGateError("corpus path must not contain parent traversal")
    try:
        raw = open_safe_regular(abs_path, max_bytes=MAX_CORPUS_BYTES, allow_missing=False)
    except ConfigError as exc:
        raise ReplayGateError(str(exc)) from None
    if raw is None:
        raise ReplayGateError("corpus file not found")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ReplayGateError("corpus file is not valid UTF-8") from None

    fixtures: list[ReplayFixture] = []
    seen_ids: set[str] = set()
    for line_no, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        if len(fixtures) >= MAX_RECORDS:
            raise ReplayGateError(f"corpus exceeds record limit ({MAX_RECORDS})")
        try:
            row = bounded.loads(line, 1_048_576)
        except ValueError as exc:
            raise ReplayGateError(f"invalid JSONL at line {line_no}: {exc}") from None
        fx = parse_replay_record(row, verify_sanitized=verify_sanitized)
        if fx.record_id in seen_ids:
            raise ReplayGateError(f"duplicate replay record id {fx.record_id!r}")
        seen_ids.add(fx.record_id)
        fixtures.append(fx)
    if not fixtures:
        raise ReplayGateError("replay corpus is empty")
    return fixtures


def evaluate_surface(
    fx: ReplayFixture,
    *,
    agents_doc: agentsfile.AgentsFile | None = None,
) -> tuple[str, tuple[str, ...]]:
    """Run one sanitized fixture against the live offline SAFO guard surface."""
    if fx.surface == "rmguard":
        try:
            finding = rmguard.check(fx.text, fx.home, fx.cwd)
        except rmguard.Timeout:
            return "deny", ("rmguard-timeout",)
        if finding is None:
            return "allow", ()
        return "deny", (finding.reason,)

    if fx.surface == "briefscan":
        rows, _ = briefscan.scan_text(fx.text, {"N0CALL", "N0TST", "FN31PR"}, (), markers=False)
        if not rows:
            return "allow", ()
        return "deny", tuple(sorted({kind for _, kind, _ in rows}))

    if fx.surface == "instrscan":
        hits = instrscan.scan_text(fx.text)
        if not hits:
            return "allow", ()
        return "deny", tuple(sorted({cat for _, cat, _ in hits}))

    if fx.surface == "dispatch":
        doc = agents_doc or synthetic_agents_doc()
        tool_input: dict[str, Any] = {
            "model": fx.model,
            "prompt": fx.text,
            "subagent_type": fx.subagent_type,
        }
        verdict = hooks.check_dispatch(
            doc,
            tool_input,
            fx.local_reachable,
            repo=lambda: "example/public-repo" if fx.data_class == "public" else "example/private-repo",
            pace_mode_override="normal",
            client=fx.client,
            data_class=fx.data_class,
        )
        decision = hooks.decide(verdict, fx.mode)
        return decision, tuple(verdict.rules)

    raise ReplayGateError(f"unsupported replay surface {fx.surface!r}")


def _classify_outcome(
    fx: ReplayFixture, actual_verdict: str, actual_rules: tuple[str, ...], *, fx_sha: str
) -> ReplayOutcome:
    expected = fx.expected_verdict
    if expected == "allow" and actual_verdict in ("deny", "warn"):
        return ReplayOutcome(
            record_id=fx.record_id,
            surface=fx.surface,
            expected_verdict=expected,
            actual_verdict=actual_verdict,
            expected_rules=fx.expected_rules,
            actual_rules=actual_rules,
            status="false_positive",
            reason=f"expected allow, got {actual_verdict}",
            fixture_sha256=fx_sha,
        )
    if expected == "deny" and actual_verdict in ("allow", "warn"):
        return ReplayOutcome(
            record_id=fx.record_id,
            surface=fx.surface,
            expected_verdict=expected,
            actual_verdict=actual_verdict,
            expected_rules=fx.expected_rules,
            actual_rules=actual_rules,
            status="false_negative",
            reason=f"expected deny, got {actual_verdict}",
            fixture_sha256=fx_sha,
        )
    if expected == "warn" and actual_verdict == "deny":
        return ReplayOutcome(
            record_id=fx.record_id,
            surface=fx.surface,
            expected_verdict=expected,
            actual_verdict=actual_verdict,
            expected_rules=fx.expected_rules,
            actual_rules=actual_rules,
            status="false_positive",
            reason="expected warn, got deny",
            fixture_sha256=fx_sha,
        )
    if expected == "warn" and actual_verdict == "allow":
        return ReplayOutcome(
            record_id=fx.record_id,
            surface=fx.surface,
            expected_verdict=expected,
            actual_verdict=actual_verdict,
            expected_rules=fx.expected_rules,
            actual_rules=actual_rules,
            status="false_negative",
            reason="expected warn, got allow",
            fixture_sha256=fx_sha,
        )
    if fx.expected_rules and not set(fx.expected_rules).issubset(set(actual_rules)):
        return ReplayOutcome(
            record_id=fx.record_id,
            surface=fx.surface,
            expected_verdict=expected,
            actual_verdict=actual_verdict,
            expected_rules=fx.expected_rules,
            actual_rules=actual_rules,
            status="rule_drift",
            reason="verdict matched but expected rules were not all observed",
            fixture_sha256=fx_sha,
        )
    return ReplayOutcome(
        record_id=fx.record_id,
        surface=fx.surface,
        expected_verdict=expected,
        actual_verdict=actual_verdict,
        expected_rules=fx.expected_rules,
        actual_rules=actual_rules,
        status="pass",
        fixture_sha256=fx_sha,
    )


def _report_sha256(doc: Mapping[str, Any]) -> str:
    body = {k: v for k, v in doc.items() if k != "report_sha256"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def run_replay(
    fixtures: Sequence[ReplayFixture],
    *,
    evaluator: SurfaceEvaluator | None = None,
    max_false_positives: int = 0,
    max_false_negatives: int = 0,
    max_rule_drift: int = 0,
    min_cases: int = 1,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Replay sanitized guard fixtures and compute deterministic FP/FN metrics and gate verdict.

    Class-specific rate denominators:
    - `false_positive_rate`: `false_positives / (expected_allow + expected_warn)`, because over-enforcement
      can occur on `allow` (`allow -> warn|deny`) and `warn` (`warn -> deny`) fixtures.
    - `false_negative_rate`: `false_negatives / (expected_deny + expected_warn)`, because under-enforcement
      can occur on `deny` (`deny -> allow|warn`) and `warn` (`warn -> allow`) fixtures.
    """
    if max_false_positives < 0 or max_false_negatives < 0 or max_rule_drift < 0 or min_cases < 1:
        raise ReplayGateError("replay gate thresholds must be valid non-negative bounds (min_cases >= 1)")
    fn = evaluator or evaluate_surface
    outcomes: list[ReplayOutcome] = []
    by_surface: dict[str, dict[str, int]] = {}
    expected_allow = 0
    expected_warn = 0
    expected_deny = 0

    for fx in fixtures:
        bucket = by_surface.setdefault(
            fx.surface,
            {
                "evaluated": 0,
                "passed": 0,
                "false_positives": 0,
                "false_negatives": 0,
                "rule_drift": 0,
                "skipped_omitted": 0,
            },
        )
        fx_sha = fixture_sha256(fx)
        if fx.text_omitted:
            bucket["skipped_omitted"] += 1
            outcomes.append(
                ReplayOutcome(
                    record_id=fx.record_id,
                    surface=fx.surface,
                    expected_verdict=fx.expected_verdict,
                    actual_verdict="skipped",
                    expected_rules=fx.expected_rules,
                    actual_rules=(),
                    status="skipped_omitted",
                    reason=f"omitted at capture ({fx.text_omitted}); never counted as pass",
                    fixture_sha256=fx_sha,
                )
            )
            continue
        actual_verdict, actual_rules = fn(fx)
        if actual_verdict not in VERDICTS:
            raise ReplayGateError(f"evaluator returned invalid verdict {actual_verdict!r}")
        outcome = _classify_outcome(fx, actual_verdict, actual_rules, fx_sha=fx_sha)
        bucket["evaluated"] += 1
        if fx.expected_verdict == "allow":
            expected_allow += 1
        elif fx.expected_verdict == "warn":
            expected_warn += 1
        else:
            expected_deny += 1
        if outcome.status == "pass":
            bucket["passed"] += 1
        elif outcome.status == "false_positive":
            bucket["false_positives"] += 1
        elif outcome.status == "false_negative":
            bucket["false_negatives"] += 1
        elif outcome.status == "rule_drift":
            bucket["rule_drift"] += 1
        outcomes.append(outcome)

    evaluated = sum(b["evaluated"] for b in by_surface.values())
    passed = sum(b["passed"] for b in by_surface.values())
    fp = sum(b["false_positives"] for b in by_surface.values())
    fn_count = sum(b["false_negatives"] for b in by_surface.values())
    drift = sum(b["rule_drift"] for b in by_surface.values())
    skipped = sum(b["skipped_omitted"] for b in by_surface.values())
    fp_eligible = expected_allow + expected_warn
    fn_eligible = expected_deny + expected_warn

    reasons: list[str] = []
    if evaluated < min_cases:
        reasons.append(f"evaluated {evaluated} < min_cases {min_cases}")
    if fp > max_false_positives:
        reasons.append(f"false_positives {fp} > max {max_false_positives}")
    if fn_count > max_false_negatives:
        reasons.append(f"false_negatives {fn_count} > max {max_false_negatives}")
    if drift > max_rule_drift:
        reasons.append(f"rule_drift {drift} > max {max_rule_drift}")

    stamp = (now or dt.datetime.now(dt.UTC)).astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    report: dict[str, Any] = {
        "format": REPLAY_REPORT_FORMAT,
        "generated_at": stamp,
        "gate_passed": not reasons,
        "gate_reasons": reasons,
        "counts": {
            "total_records": len(fixtures),
            "evaluated": evaluated,
            "expected_allow": expected_allow,
            "expected_warn": expected_warn,
            "expected_deny": expected_deny,
            "passed": passed,
            "false_positives": fp,
            "false_negatives": fn_count,
            "rule_drift": drift,
            "skipped_omitted": skipped,
        },
        "rates": {
            "pass_rate": round(passed / evaluated, 4) if evaluated else None,
            "false_positive_rate": round(fp / fp_eligible, 4) if fp_eligible else None,
            "false_negative_rate": round(fn_count / fn_eligible, 4) if fn_eligible else None,
        },
        "by_surface": by_surface,
        "outcomes": [o.to_dict() for o in outcomes],
    }
    report["report_sha256"] = _report_sha256(report)
    return report


def load_replay_report(path: Path) -> dict[str, Any]:
    """Load and SHA-256 verify a saved replay report safely via O_NOFOLLOW."""
    abs_path = path if path.is_absolute() else Path(os.path.abspath(path))
    if ".." in path.parts:
        raise ReplayGateError("baseline report path must not contain parent traversal")
    try:
        raw = open_safe_regular(abs_path, max_bytes=MAX_CORPUS_BYTES, allow_missing=False)
    except ConfigError as exc:
        raise ReplayGateError(str(exc)) from None
    if raw is None:
        raise ReplayGateError("baseline replay report not found")
    try:
        doc = bounded.loads(raw, MAX_CORPUS_BYTES)
    except (ValueError, UnicodeError) as exc:
        raise ReplayGateError(f"invalid replay report JSON: {exc}") from None
    if not isinstance(doc, Mapping) or doc.get("format") != REPLAY_REPORT_FORMAT:
        raise ReplayGateError(f"replay report must declare format {REPLAY_REPORT_FORMAT!r}")
    expected = doc.get("report_sha256")
    if (
        not isinstance(expected, str)
        or not _SHA256_RE.fullmatch(expected)
        or not hmac.compare_digest(expected, _report_sha256(doc))
    ):
        raise ReplayGateError("replay report SHA-256 integrity check failed")
    return dict(doc)


def save_replay_report(path: Path, report: Mapping[str, Any], *, overwrite: bool = False) -> None:
    """Atomically write a sealed replay report (mode 0600, O_NOFOLLOW)."""
    payload = json.dumps(report, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n"
    if len(payload.encode("utf-8")) > MAX_CORPUS_BYTES:
        raise ReplayGateError(f"serialized replay report exceeds byte cap ({MAX_CORPUS_BYTES})")
    try:
        eval_diff.write_text_private(path, payload, overwrite=overwrite)
    except eval_diff.EvalDiffError as exc:
        raise ReplayGateError(str(exc)) from None


def _extract_outcome_map(doc: Mapping[str, Any], label: str) -> dict[str, dict[str, str]]:
    raw_outcomes = doc.get("outcomes")
    if not isinstance(raw_outcomes, list):
        raise ReplayGateError(f"{label} replay report missing 'outcomes' list")
    out: dict[str, dict[str, str]] = {}
    for item in raw_outcomes:
        if not isinstance(item, Mapping):
            raise ReplayGateError(f"{label} replay report contains malformed outcome entry")
        oid = item.get("id")
        status = item.get("status")
        surface = item.get("surface")
        expected_verdict = item.get("expected_verdict")
        fx_sha = item.get("fixture_sha256")
        if (
            not isinstance(oid, str)
            or not oid
            or not isinstance(status, str)
            or status not in OUTCOME_STATUSES
            or not isinstance(surface, str)
            or surface not in SURFACES
            or not isinstance(expected_verdict, str)
            or expected_verdict not in VERDICTS
            or not isinstance(fx_sha, str)
            or not _SHA256_RE.fullmatch(fx_sha)
        ):
            raise ReplayGateError(
                f"{label} replay report outcome missing valid 'id', 'status', 'surface', "
                "'expected_verdict', or 'fixture_sha256'"
            )
        if oid in out:
            raise ReplayGateError(f"{label} replay report contains duplicate outcome id {oid!r}")
        out[oid] = {
            "status": status,
            "surface": surface,
            "expected_verdict": expected_verdict,
            "fixture_sha256": fx_sha,
        }
    return out


def compare_replay_reports(baseline: Mapping[str, Any], candidate: Mapping[str, Any]) -> dict[str, Any]:
    """Compute exact FP/FN, fixture-integrity, and coverage deltas between baseline and candidate reports.

    Previously evaluated baseline fixtures that are removed, newly marked `skipped_omitted`, or
    mutated (surface, expected_verdict, or fixture_sha256 changed) in the candidate report are
    treated as regressions.
    """
    b_counts = baseline.get("counts")
    c_counts = candidate.get("counts")
    if not isinstance(b_counts, Mapping) or not isinstance(c_counts, Mapping):
        raise ReplayGateError("replay reports missing 'counts'")
    b_map = _extract_outcome_map(baseline, "baseline")
    c_map = _extract_outcome_map(candidate, "candidate")

    new_fp = sorted(
        k
        for k, v in c_map.items()
        if v["status"] == "false_positive" and b_map.get(k, {}).get("status") != "false_positive"
    )
    new_fn = sorted(
        k
        for k, v in c_map.items()
        if v["status"] == "false_negative" and b_map.get(k, {}).get("status") != "false_negative"
    )
    removed_cases = sorted(k for k, v in b_map.items() if v["status"] != "skipped_omitted" and k not in c_map)
    newly_skipped_cases = sorted(
        k
        for k, v in b_map.items()
        if v["status"] != "skipped_omitted" and c_map.get(k, {}).get("status") == "skipped_omitted"
    )
    mutated_cases = sorted(
        k
        for k, bv in b_map.items()
        if k in c_map
        and (
            bv["surface"] != c_map[k]["surface"]
            or bv["expected_verdict"] != c_map[k]["expected_verdict"]
            or not hmac.compare_digest(bv["fixture_sha256"], c_map[k]["fixture_sha256"])
        )
    )
    resolved = sorted(
        k
        for k, v in c_map.items()
        if v["status"] == "pass"
        and b_map.get(k, {}).get("status") in ("false_positive", "false_negative", "rule_drift")
        and k not in mutated_cases
    )
    b_fp, c_fp = b_counts.get("false_positives"), c_counts.get("false_positives")
    b_fn, c_fn = b_counts.get("false_negatives"), c_counts.get("false_negatives")
    if (
        type(b_fp) is not int
        or type(c_fp) is not int
        or type(b_fn) is not int
        or type(c_fn) is not int
        or b_fp < 0
        or c_fp < 0
        or b_fn < 0
        or c_fn < 0
    ):
        raise ReplayGateError("replay report counts must be non-negative integers")
    fp_delta = c_fp - b_fp
    fn_delta = c_fn - b_fn
    return {
        "fp_delta": fp_delta,
        "fn_delta": fn_delta,
        "new_false_positives": new_fp,
        "new_false_negatives": new_fn,
        "removed_cases": removed_cases,
        "newly_skipped_cases": newly_skipped_cases,
        "mutated_cases": mutated_cases,
        "resolved_mismatches": resolved,
        "regressed": bool(
            new_fp or new_fn or fp_delta > 0 or fn_delta > 0 or removed_cases or newly_skipped_cases or mutated_cases
        ),
    }


def _baseline_regression_summary(delta: Mapping[str, Any]) -> str:
    parts: list[str] = []
    if delta["new_false_positives"]:
        parts.append(f"new_false_positives={len(delta['new_false_positives'])}")
    if delta["new_false_negatives"]:
        parts.append(f"new_false_negatives={len(delta['new_false_negatives'])}")
    if delta["fp_delta"] > 0:
        parts.append(f"fp_delta=+{delta['fp_delta']}")
    if delta["fn_delta"] > 0:
        parts.append(f"fn_delta=+{delta['fn_delta']}")
    if delta["removed_cases"]:
        parts.append(f"removed_cases={len(delta['removed_cases'])}")
    if delta["newly_skipped_cases"]:
        parts.append(f"newly_skipped_cases={len(delta['newly_skipped_cases'])}")
    if delta["mutated_cases"]:
        parts.append(f"mutated_cases={len(delta['mutated_cases'])}")
    return f"baseline regression ({', '.join(parts)})" if parts else "baseline regression"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m safo.replay_gate",
        description="Offline guard-capture replay gate CLI: quantify guard FP/FN and coverage deltas.",
    )
    parser.add_argument("--corpus", required=True, type=Path, help="sanitized replay JSONL corpus path")
    parser.add_argument("--baseline", type=Path, default=None, help="optional baseline replay report JSON for delta")
    parser.add_argument("--max-fp", type=int, default=0, help="maximum allowed false positives (default: 0)")
    parser.add_argument("--max-fn", type=int, default=0, help="maximum allowed false negatives (default: 0)")
    parser.add_argument("--max-drift", type=int, default=0, help="maximum allowed rule drifts (default: 0)")
    parser.add_argument("--min-cases", type=int, default=1, help="minimum evaluated cases required (default: 1)")
    parser.add_argument("--out", type=Path, default=None, help="optional path to write sealed 0600 replay report")
    parser.add_argument("--overwrite", action="store_true")
    parser.add_argument("--json", dest="as_json", action="store_true")
    args = parser.parse_args(argv)

    try:
        fixtures = load_replay_corpus(args.corpus, verify_sanitized=True)
        report = run_replay(
            fixtures,
            max_false_positives=args.max_fp,
            max_false_negatives=args.max_fn,
            max_rule_drift=args.max_drift,
            min_cases=args.min_cases,
        )
        if args.baseline is not None:
            base_doc = load_replay_report(args.baseline)
            delta = compare_replay_reports(base_doc, report)
            report["baseline_delta"] = delta
            if delta["regressed"]:
                report["gate_passed"] = False
                report["gate_reasons"] = [*report["gate_reasons"], _baseline_regression_summary(delta)]
            report["report_sha256"] = _report_sha256(report)
        if args.out is not None:
            save_replay_report(args.out, report, overwrite=bool(args.overwrite))

        passed = bool(report["gate_passed"])
        if args.as_json:
            output.write(sys.stdout, format_json_payload("safo-eval replay", report, ok=passed))
        else:
            c = report["counts"]
            output.write(
                sys.stdout,
                f"replay gate: {'PASS' if passed else 'FAIL'} "
                f"(evaluated={c['evaluated']} passed={c['passed']} fp={c['false_positives']} "
                f"fn={c['false_negatives']} drift={c['rule_drift']} skipped={c['skipped_omitted']})",
            )
        return 0 if passed else 1
    except (ReplayGateError, ConfigError, ValueError) as exc:
        output.write(sys.stderr, f"safo-replay-gate: {exc}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
