# SPDX-License-Identifier: Apache-2.0
"""Unit, adversarial, and revert-proof tests for SAFO#1306 diff_pack and handoff_envelope."""

from __future__ import annotations

import datetime as dt
import json
import os
import stat
from pathlib import Path
from typing import Any

import pytest

from safo import diff_pack, handoff_envelope, localeval

FIXED_NOW = dt.datetime(2026, 12, 30, 5, 0, 0, tzinfo=dt.UTC)
COMMIT_A = "a" * 40
COMMIT_B = "b" * 40

SAMPLE_DIFF = """diff --git a/package-lock.json b/package-lock.json
index 1111111..2222222 100644
--- a/package-lock.json
+++ b/package-lock.json
@@ -1,2 +1,4 @@
 {
+  "lockfileVersion": 3,
+  "packages": {"huge": "generated"}
 }
diff --git a/docs/notes.md b/docs/notes.md
index 1111111..2222222 100644
--- a/docs/notes.md
+++ b/docs/notes.md
@@ -1,1 +1,2 @@
 # Notes
+Added one line.
diff --git a/src/safo/auth_guard.py b/src/safo/auth_guard.py
index 1111111..2222222 100644
--- a/src/safo/auth_guard.py
+++ b/src/safo/auth_guard.py
@@ -10,3 +10,5 @@ def verify_token(token: str) -> bool:
     if not token:
         return False
+    if len(token) > 256:
+        return False
     return True
"""


# -- Gap 41: Semantic diff packing ----------------------------------------------------------------------------


def test_diff_pack_orders_security_first_and_compresses_lockfiles() -> None:
    packed = diff_pack.pack_diff(SAMPLE_DIFF, token_budget=4000)
    paths = [f["path"] for f in packed["files"]]
    assert paths == ["src/safo/auth_guard.py", "docs/notes.md", "package-lock.json"]
    assert packed["files"][0]["risk_tier"] == 0
    assert "STRIDE" in packed["files"][0]["frameworks"]
    assert packed["files"][0]["symbols"] == ["verify_token"]
    assert packed["files"][2]["compressed"] is True
    assert packed["compressed_count"] == 1
    assert packed["within_budget"] is True
    assert packed["security_truncated"] is False
    assert "[COMPRESSED:generated-or-lockfile] package-lock.json" in packed["rendered"]


def test_diff_pack_strict_budget_refuses_security_truncation() -> None:
    # Tiny budget forces truncation of Tier-0 security hunk -> fail closed in strict mode.
    big_sec = (
        "diff --git a/src/safo/auth_guard.py b/src/safo/auth_guard.py\n"
        "@@ -1,0 +1,180 @@ def check_auth():\n" + "".join(f"+    check_line_{i} = True\n" for i in range(180))
    )
    with pytest.raises(diff_pack.DiffPackError, match="security-critical diff hunk truncated"):
        diff_pack.pack_diff(big_sec, token_budget=128, strict_security_budget=True)

    # Non-strict mode reports security_truncated=True explicitly.
    non_strict = diff_pack.pack_diff(big_sec, token_budget=128, strict_security_budget=False)
    assert non_strict["security_truncated"] is True
    assert non_strict["within_budget"] is True


def test_diff_pack_rejects_traversal_and_oversize_inputs() -> None:
    traversal = "diff --git a/../etc/passwd b/../etc/passwd\n@@ -1,1 +1,1 @@\n+x\n"
    with pytest.raises(diff_pack.DiffPackError, match="\\.\\."):
        diff_pack.pack_diff(traversal)
    with pytest.raises(diff_pack.DiffPackError, match="NUL"):
        diff_pack.pack_diff(SAMPLE_DIFF + "\x00")
    with pytest.raises(diff_pack.DiffPackError, match="token_budget"):
        diff_pack.pack_diff(SAMPLE_DIFF, token_budget=10)
    # In-memory tampered prior_store rejected by deduplicate_findings.
    f = diff_pack.parse_finding(
        {
            "path": "src/safo/diff_pack.py",
            "symbol": "pack_diff",
            "line_start": 10,
            "line_end": 12,
            "severity": "low",
            "rule_class": "B1",
            "message": "note",
        }
    )
    store = diff_pack.deduplicate_findings([f], current_round=1)
    bad_store = dict(store)
    bad_store["current_round"] = 99
    with pytest.raises(diff_pack.DiffPackError, match="SHA-256 integrity"):
        diff_pack.deduplicate_findings([f], prior_store=bad_store, current_round=2)


# -- Gap 42: Cross-round finding deduplication ----------------------------------------------------------------


def test_finding_deduplication_tracks_new_repeat_s3_fixed_and_reopened(tmp_path: Path) -> None:
    f1_daybreak = diff_pack.parse_finding(
        {
            "path": "./src/safo/auth_guard.py",
            "symbol": "verify_token",
            "line_start": 12,
            "line_end": 14,
            "severity": "High",
            "rule_class": "O1",
            "message": "Missing bound check",
            "round": 1,
            "tool": "daybreak",
        }
    )
    # Same finding reported by a second tool in round 1 with slightly different path prefix -> identical fingerprint.
    f1_copilot = diff_pack.parse_finding(
        {
            "path": "src/safo/auth_guard.py",
            "symbol": "VERIFY_TOKEN",
            "line_start": 13,
            "line_end": 15,
            "severity": "high",
            "rule_class": "o1",
            "message": "Unbounded token length",
            "round": 1,
            "tool": "copilot",
        }
    )
    f2_other = diff_pack.parse_finding(
        {
            "path": "src/safo/diff_pack.py",
            "symbol": "",
            "line_start": 42,
            "line_end": 44,
            "severity": "medium",
            "rule_class": "P1",
            "message": "Missing header check",
            "round": 1,
            "tool": "reviewer",
        }
    )
    assert diff_pack.finding_fingerprint(f1_daybreak) == diff_pack.finding_fingerprint(f1_copilot)
    fp1 = diff_pack.finding_fingerprint(f1_daybreak)
    fp2 = diff_pack.finding_fingerprint(f2_other)

    # Round 1: collapses duplicate from copilot, records 2 unique new findings.
    r1 = diff_pack.deduplicate_findings([f1_daybreak, f1_copilot, f2_other], current_round=1)
    assert r1["counts"]["unique_total"] == 2
    assert r1["counts"]["collapsed_duplicates"] == 1
    assert r1["counts"]["new"] == 2
    assert r1["entries"][fp1]["tools"] == ["copilot", "daybreak"]

    # Round 2: fp1 repeats, fp2 disappears -> fp2 marked fixed!
    r2 = diff_pack.deduplicate_findings([f1_daybreak], prior_store=r1, current_round=2)
    assert r2["entries"][fp1]["state"] == "repeat"
    assert r2["entries"][fp2]["state"] == "fixed"

    # Round 3: fp1 repeats a 3rd time -> s3_repeat; fp2 returns -> reopened!
    r3 = diff_pack.deduplicate_findings([f1_daybreak, f2_other], prior_store=r2, current_round=3)
    assert r3["entries"][fp1]["state"] == "s3_repeat"
    assert r3["entries"][fp2]["state"] == "reopened"

    # Persistence + tamper check.
    store_path = tmp_path / "findings.json"
    diff_pack.save_finding_store(store_path, r3)
    assert stat.S_IMODE(store_path.stat().st_mode) == 0o600
    reloaded = diff_pack.load_finding_store(store_path)
    assert reloaded["store_sha256"] == r3["store_sha256"]

    tampered = json.loads(store_path.read_text(encoding="utf-8"))
    tampered["entries"][fp1]["state"] = "fixed"
    store_path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(diff_pack.DiffPackError, match="SHA-256 integrity"):
        diff_pack.load_finding_store(store_path)


# -- Gap 45: Strict typed handoff envelopes -------------------------------------------------------------------


def _build_valid_envelope(**overrides: Any) -> handoff_envelope.HandoffEnvelope:
    kwargs: dict[str, Any] = {
        "stage": "implementer",
        "target_stage": "reviewer",
        "issue": "ChiefGyk3D/scrum-around-and-find-out#1306",
        "commit_sha": COMMIT_A,
        "changed_files": ["src/safo/eval_loop.py", "tests/test_eval_loop_1306.py"],
        "test_results": [
            handoff_envelope.TestResult(command="pytest tests/test_eval_loop_1306.py", exit_code=0, passed=True)
        ],
        "cleanup": handoff_envelope.CleanupReport(removed=("tmp-run.log",), kept=("src/safo/eval_loop.py",)),
        "cia_impact": handoff_envelope.CiaImpact(
            confidentiality="DLP scrubbing fails closed on unredactable fixtures",
            integrity="SHA-256 sealed envelopes and replay reports",
            availability="100% offline Tier-0 execution with bounded caps",
            hardening_level="Tier-0 fail-closed baseline",
        ),
        "local_llm": "n/a - code and implementation work",
        "attempt": 1,
        "now": FIXED_NOW,
    }
    kwargs.update(overrides)
    return handoff_envelope.build_handoff_envelope(**kwargs)


def test_handoff_envelope_round_trip_and_bindings(tmp_path: Path) -> None:
    env = _build_valid_envelope()
    path = tmp_path / "handoff.json"
    handoff_envelope.write_handoff_envelope(path, env)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600

    loaded = handoff_envelope.load_handoff_envelope(
        path,
        expected_commit_sha=COMMIT_A,
        expected_issue="ChiefGyk3D/scrum-around-and-find-out#1306",
        expected_stage="implementer",
    )
    assert loaded == env

    # Commit SHA mismatch fails closed.
    with pytest.raises(handoff_envelope.HandoffEnvelopeError, match="commit_sha binding mismatch"):
        handoff_envelope.load_handoff_envelope(path, expected_commit_sha=COMMIT_B)


def test_handoff_envelope_rejects_unknown_tampered_oversized_and_inconsistent_fields(tmp_path: Path) -> None:
    env = _build_valid_envelope()
    doc = env.to_dict()

    # Unknown field rejected.
    extra = dict(doc)
    extra["injected_field"] = "evil"
    with pytest.raises(handoff_envelope.HandoffEnvelopeError, match="unknown fields"):
        handoff_envelope.parse_handoff_envelope(extra)

    # Tampered digest rejected.
    tampered = dict(doc)
    tampered["notes"] = "silently altered after signing"
    with pytest.raises(handoff_envelope.HandoffEnvelopeError, match="integrity check failed"):
        handoff_envelope.parse_handoff_envelope(tampered)

    # Inconsistent test result (passed=True with exit_code=1) rejected.
    bad_test = dict(doc)
    bad_test["test_results"] = [{"command": "pytest", "exit_code": 1, "passed": True, "summary": ""}]
    bad_test["envelope_sha256"] = handoff_envelope.compute_envelope_sha256(bad_test)
    with pytest.raises(handoff_envelope.HandoffEnvelopeError, match="non-zero exit_code"):
        handoff_envelope.parse_handoff_envelope(bad_test)

    # Duplicate JSON key rejected.
    dup_raw = '{"stage":"implementer","stage":"reviewer"}'
    with pytest.raises(handoff_envelope.HandoffEnvelopeError, match="duplicate JSON key"):
        handoff_envelope.parse_handoff_envelope(dup_raw)

    # Oversized payload rejected.
    huge = b"{" + b" " * (handoff_envelope.MAX_ENVELOPE_BYTES + 10) + b"}"
    with pytest.raises(handoff_envelope.HandoffEnvelopeError, match="byte cap"):
        handoff_envelope.parse_handoff_envelope(huge)

    # Reviewer handoff without explicit review_verdict/stop_rule rejected.
    with pytest.raises(handoff_envelope.HandoffEnvelopeError, match="review_verdict"):
        _build_valid_envelope(stage="reviewer", target_stage="coordinator", review_verdict="n/a", stop_rule="n/a")

    # Symlink and FIFO refused on load.
    p = tmp_path / "env.json"
    handoff_envelope.write_handoff_envelope(p, env)
    link = tmp_path / "env-link.json"
    link.symlink_to(p)
    with pytest.raises(handoff_envelope.HandoffEnvelopeError, match="symlink"):
        handoff_envelope.load_handoff_envelope(link)

    fifo = tmp_path / "env.fifo"
    os.mkfifo(fifo)
    with pytest.raises(handoff_envelope.HandoffEnvelopeError, match=r"non-regular|FIFO"):
        handoff_envelope.load_handoff_envelope(fifo)


def test_handoff_one_bounded_retry_then_escalate() -> None:
    bad_raw = '{"format": "wrong"}'
    first = handoff_envelope.evaluate_handoff_attempt(bad_raw, attempt=1)
    assert first.valid is False
    assert first.action == "retry"
    assert first.next_attempt == 2
    assert first.errors

    second = handoff_envelope.evaluate_handoff_attempt(bad_raw, attempt=2)
    assert second.valid is False
    assert second.action == "escalate"
    assert second.next_attempt is None

    valid_env = _build_valid_envelope(attempt=2)
    ok = handoff_envelope.evaluate_handoff_attempt(
        json.dumps(valid_env.to_dict()),
        attempt=2,
        expected_commit_sha=COMMIT_A,
    )
    assert ok.valid is True
    assert ok.action == "accept"
    assert ok.envelope == valid_env


def test_safo_eval_cli_diff_pack_and_handoff(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    diff_file = tmp_path / "pr.diff"
    diff_file.write_text(SAMPLE_DIFF, encoding="utf-8")
    assert localeval.entry(["diff-pack", "pack", "--diff-file", str(diff_file), "--json"]) == 0
    dp_out = json.loads(capsys.readouterr().out)
    assert dp_out["ok"] is True
    assert dp_out["files"][0]["path"] == "src/safo/auth_guard.py"

    env_path = tmp_path / "handoff.json"
    handoff_envelope.write_handoff_envelope(env_path, _build_valid_envelope())
    assert (
        localeval.entry(["handoff", "validate", "--file", str(env_path), "--expected-commit", COMMIT_A, "--json"]) == 0
    )
    ho_out = json.loads(capsys.readouterr().out)
    assert ho_out["ok"] is True
    assert ho_out["action"] == "accept"


# -- Round 1 regression tests (1306-07, 1306-08, 1306-10, 1306-11) --------------------------------------------


def test_r1_1306_07_diff_pack_never_compresses_security_paths_under_generated_or_dist() -> None:
    sec_diff = """diff --git a/src/safo/generated/policy.py b/src/safo/generated/policy.py
--- a/src/safo/generated/policy.py
+++ b/src/safo/generated/policy.py
@@ -1,1 +1,2 @@ def check_policy():
     return False
+    return True
diff --git a/.github/workflows/dist/deploy.yml b/.github/workflows/dist/deploy.yml
--- a/.github/workflows/dist/deploy.yml
+++ b/.github/workflows/dist/deploy.yml
@@ -1,1 +1,2 @@
 name: deploy
+permissions: write-all
diff --git a/src/safo/generated/requirements.txt b/src/safo/generated/requirements.txt
--- a/src/safo/generated/requirements.txt
+++ b/src/safo/generated/requirements.txt
@@ -1,1 +1,2 @@
 PyYAML==6.0.4
+requests==2.32.3
diff --git a/docs/requirements.txt b/docs/requirements.txt
--- a/docs/requirements.txt
+++ b/docs/requirements.txt
@@ -1,1 +1,2 @@
 mkdocs==1.6.1
+PyYAML==6.0.4
diff --git a/assets/dist/bundle.min.js b/assets/dist/bundle.min.js
--- a/assets/dist/bundle.min.js
+++ b/assets/dist/bundle.min.js
@@ -1,1 +1,2 @@
 console.log(1);
+console.log(2);
"""
    packed = diff_pack.pack_diff(sec_diff, token_budget=4000)
    by_path = {f["path"]: f for f in packed["files"]}
    assert by_path["src/safo/generated/policy.py"]["risk_tier"] == 0
    assert by_path["src/safo/generated/policy.py"]["compressed"] is False
    assert by_path[".github/workflows/dist/deploy.yml"]["risk_tier"] == 0
    assert by_path[".github/workflows/dist/deploy.yml"]["compressed"] is False
    assert by_path["src/safo/generated/requirements.txt"]["risk_tier"] == 0
    assert by_path["src/safo/generated/requirements.txt"]["compressed"] is False
    assert by_path["docs/requirements.txt"]["risk_tier"] == 0
    assert by_path["docs/requirements.txt"]["compressed"] is False
    assert by_path["assets/dist/bundle.min.js"]["risk_tier"] == 4
    assert by_path["assets/dist/bundle.min.js"]["compressed"] is True


def test_r4_1306_r3_01_hunk_accepts_triple_plus_and_triple_minus_body_lines() -> None:
    frontmatter_and_inc = (
        "diff --git a/src/safo/counter.py b/src/safo/counter.py\n"
        "--- a/src/safo/counter.py\n"
        "+++ b/src/safo/counter.py\n"
        "@@ -1,2 +1,2 @@\n"
        "----\n"
        " keep\n"
        "+++counter;\n"
    )
    packed = diff_pack.pack_diff(frontmatter_and_inc, token_budget=4000)
    assert packed["file_count"] == 1
    assert packed["files"][0]["added"] == 1
    assert packed["files"][0]["removed"] == 1


def test_r1_1306_08_diff_pack_fails_closed_on_malformed_hunk_or_quoted_git_header() -> None:
    quoted_diff = 'diff --git "a/src/safo/auth.py" "b/src/safo/auth.py"\n@@ -1,0 +1,1 @@\n+x\n'
    with pytest.raises(diff_pack.DiffPackError, match="malformed or quoted"):
        diff_pack.pack_diff(quoted_diff)

    bad_hunk = "diff --git a/src/safo/auth.py b/src/safo/auth.py\n@@ bogus header @@\n+x\n"
    with pytest.raises(diff_pack.DiffPackError, match="malformed unified diff hunk"):
        diff_pack.pack_diff(bad_hunk)

    zero_hunk = "diff --git a/src/safo/auth.py b/src/safo/auth.py\n--- a/src/safo/auth.py\n+++ b/src/safo/auth.py\n"
    with pytest.raises(diff_pack.DiffPackError, match="zero parsed hunks"):
        diff_pack.pack_diff(zero_hunk)

    # 1306-08a: --- / +++ path disagreeing with diff --git must fail closed.
    spoofed = (
        "diff --git a/docs/readme.md b/docs/readme.md\n"
        "--- a/src/safo/auth.py\n"
        "+++ b/src/safo/auth.py\n"
        "@@ -1,0 +1,1 @@\n"
        "+x\n"
    )
    with pytest.raises(diff_pack.DiffPackError, match="disagrees with 'diff --git'"):
        diff_pack.pack_diff(spoofed)

    # 1306-08b: truncated hunk whose body line count does not match @@ header must fail closed.
    truncated_hunk = (
        "diff --git a/src/safo/auth.py b/src/safo/auth.py\n"
        "--- a/src/safo/auth.py\n"
        "+++ b/src/safo/auth.py\n"
        "@@ -1,2 +1,4 @@\n"
        " line1\n"
        "+added1\n"
    )
    with pytest.raises(diff_pack.DiffPackError, match="hunk line count mismatch"):
        diff_pack.pack_diff(truncated_hunk)


def test_r1_1306_10_dedup_open_precedence_over_fixed_in_same_round() -> None:
    f_open = diff_pack.parse_finding(
        {
            "path": "src/safo/auth_guard.py",
            "symbol": "verify_token",
            "line_start": 10,
            "line_end": 12,
            "severity": "high",
            "rule_class": "O1",
            "message": "Still open",
            "tool": "daybreak",
            "status": "open",
        }
    )
    f_fixed = diff_pack.parse_finding(
        {
            "path": "src/safo/auth_guard.py",
            "symbol": "verify_token",
            "line_start": 10,
            "line_end": 12,
            "severity": "high",
            "rule_class": "O1",
            "message": "Claimed fixed",
            "tool": "copilot",
            "status": "fixed",
        }
    )
    fp = diff_pack.finding_fingerprint(f_open)
    # Order 1: open then fixed -> MUST remain open ("new"), not "fixed".
    res_of = diff_pack.deduplicate_findings([f_open, f_fixed], current_round=1)
    assert res_of["entries"][fp]["state"] == "new"
    assert res_of["entries"][fp]["tools"] == ["copilot", "daybreak"]
    # Order 2: fixed then open -> MUST also be open ("new").
    res_fo = diff_pack.deduplicate_findings([f_fixed, f_open], current_round=1)
    assert res_fo["entries"][fp]["state"] == "new"


def test_r1_1306_11_handoff_evaluate_attempt_enforces_attempt_match() -> None:
    env_attempt_1 = _build_valid_envelope(attempt=1)
    mismatch = handoff_envelope.evaluate_handoff_attempt(
        json.dumps(env_attempt_1.to_dict()),
        attempt=2,
        expected_commit_sha=COMMIT_A,
    )
    assert mismatch.valid is False
    assert mismatch.action == "escalate"
    assert any("does not match expected attempt" in e for e in mismatch.errors)
