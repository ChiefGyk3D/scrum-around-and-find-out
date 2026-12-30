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


# -- Copilot PR #1348 regression tests ------------------------------------------------------------------------


def test_copilot_estimate_tokens_accounts_for_punctuation_heavy_code() -> None:
    punct_code = "a[b].c(d,e);"
    # 1 whitespace word and ceil(12/4)=3 bytes, but 12 code/punctuation pieces.
    assert diff_pack.estimate_tokens(punct_code) == 12


def test_copilot_diff_pack_preserves_metadata_only_and_binary_changes() -> None:
    meta_diff = """diff --git a/src/safo/auth_guard.py b/src/safo/auth_guard.py
old mode 100644
new mode 100755
diff --git a/docs/old-name.md b/docs/new-name.md
similarity index 100%
rename from docs/old-name.md
rename to docs/new-name.md
diff --git a/assets/icon.bin b/assets/icon.bin
Binary files a/assets/icon.bin and b/assets/icon.bin differ
"""
    packed = diff_pack.pack_diff(meta_diff, token_budget=4000)
    by_path = {f["path"]: f for f in packed["files"]}
    assert by_path["src/safo/auth_guard.py"]["metadata"] == ["old mode 100644", "new mode 100755"]
    assert "old mode 100644\nnew mode 100755" in packed["rendered"]
    assert by_path["docs/new-name.md"]["metadata"] == [
        "similarity index 100%",
        "rename from docs/old-name.md",
        "rename to docs/new-name.md",
    ]
    assert "rename from docs/old-name.md" in packed["rendered"]
    assert by_path["assets/icon.bin"]["metadata"] == ["Binary files a/assets/icon.bin and b/assets/icon.bin differ"]
    assert "Binary files a/assets/icon.bin and b/assets/icon.bin differ" in packed["rendered"]

    # Spoofed rename header fails closed.
    spoof_rename = (
        "diff --git a/docs/a.md b/docs/b.md\n"
        "similarity index 100%\n"
        "rename from docs/a.md\n"
        "rename to src/safo/auth_guard.py\n"
    )
    with pytest.raises(diff_pack.DiffPackError, match="disagrees with 'diff --git'"):
        diff_pack.pack_diff(spoof_rename)

    # Empty section with neither hunks nor metadata fails closed.
    empty_sec = "diff --git a/docs/a.md b/docs/a.md\nindex 1111111..2222222 100644\n"
    with pytest.raises(diff_pack.DiffPackError, match="neither hunks nor metadata"):
        diff_pack.pack_diff(empty_sec)


def test_daybreak_r1_01_git_binary_patch_rejects_hidden_hunks_and_malformed_lines() -> None:
    # Valid GIT binary patch with literal header and RFC-1924/git base85 line parses cleanly.
    valid_bin = "diff --git a/assets/blob.bin b/assets/blob.bin\nGIT binary patch\nliteral 4\nLcmZQz0000100000\n"
    packed = diff_pack.pack_diff(valid_bin, token_budget=4000)
    assert packed["files"][0]["metadata"] == ["GIT binary patch"]

    # Smuggled text hunk after GIT binary patch MUST fail closed (R1-01).
    smuggled_hunk = (
        "diff --git a/src/safo/auth_guard.py b/src/safo/auth_guard.py\n"
        "GIT binary patch\n"
        "@@ -1,1 +1,2 @@\n"
        " return False\n"
        "+return True\n"
    )
    with pytest.raises(diff_pack.DiffPackError, match="malformed line inside 'GIT binary patch'"):
        diff_pack.pack_diff(smuggled_hunk)

    # GIT binary patch mixed with --- / +++ text headers MUST fail closed (R1-01).
    mixed_text = (
        "diff --git a/src/safo/auth_guard.py b/src/safo/auth_guard.py\n"
        "--- a/src/safo/auth_guard.py\n"
        "+++ b/src/safo/auth_guard.py\n"
        "GIT binary patch\n"
        "literal 4\n"
        "LcmZQz0000100000\n"
    )
    with pytest.raises(diff_pack.DiffPackError, match="conflicting 'GIT binary patch'"):
        diff_pack.pack_diff(mixed_text)

    # Binary files marker followed by text hunk MUST fail closed (R1-01).
    mixed_bin_files = (
        "diff --git a/src/safo/auth_guard.py b/src/safo/auth_guard.py\n"
        "Binary files a/src/safo/auth_guard.py and b/src/safo/auth_guard.py differ\n"
        "@@ -1,1 +1,2 @@\n"
        " x\n"
        "+y\n"
    )
    with pytest.raises(diff_pack.DiffPackError, match="mixed binary and text"):
        diff_pack.pack_diff(mixed_bin_files)

    # Empty GIT binary patch missing literal/delta payload fails closed.
    empty_bin = "diff --git a/assets/blob.bin b/assets/blob.bin\nGIT binary patch\n"
    with pytest.raises(diff_pack.DiffPackError, match="missing literal/delta payload"):
        diff_pack.pack_diff(empty_bin)

    # Non-zero literal chunk with zero base85 payload lines MUST fail closed (R2-01).
    truncated_chunk = "diff --git a/assets/blob.bin b/assets/blob.bin\nGIT binary patch\nliteral 4\n"
    with pytest.raises(diff_pack.DiffPackError, match="missing literal/delta payload"):
        diff_pack.pack_diff(truncated_chunk)

    # Non-zero chunk followed directly by another chunk without base85 data fails closed (R2-01).
    empty_first_chunk = (
        "diff --git a/assets/blob.bin b/assets/blob.bin\nGIT binary patch\nliteral 4\nliteral 4\nLcmZQz0000100000\n"
    )
    with pytest.raises(diff_pack.DiffPackError, match="missing base85 payload"):
        diff_pack.pack_diff(empty_first_chunk)

    # Zero-byte literal 0 with no base85 lines remains valid.
    zero_bin = "diff --git a/assets/empty.bin b/assets/empty.bin\nGIT binary patch\nliteral 0\n"
    assert diff_pack.pack_diff(zero_bin, token_budget=4000)["files"][0]["metadata"] == ["GIT binary patch"]


def test_daybreak_r1_03_unpaired_or_duplicate_metadata_headers_fail_closed() -> None:
    unpaired_rename = "diff --git a/src/safo/a.py b/src/safo/b.py\nrename from src/safo/a.py\n"
    with pytest.raises(diff_pack.DiffPackError, match="unpaired rename"):
        diff_pack.pack_diff(unpaired_rename)

    unpaired_copy = "diff --git a/src/safo/a.py b/src/safo/b.py\ncopy to src/safo/b.py\n"
    with pytest.raises(diff_pack.DiffPackError, match="unpaired copy"):
        diff_pack.pack_diff(unpaired_copy)

    unpaired_mode = "diff --git a/src/safo/a.py b/src/safo/a.py\nold mode 100644\n"
    with pytest.raises(diff_pack.DiffPackError, match="unpaired mode"):
        diff_pack.pack_diff(unpaired_mode)

    dup_mode = "diff --git a/src/safo/a.py b/src/safo/a.py\nold mode 100644\nold mode 100644\nnew mode 100755\n"
    with pytest.raises(diff_pack.DiffPackError, match="duplicate 'old mode'"):
        diff_pack.pack_diff(dup_mode)


def test_copilot_diff_pack_budget_accounts_for_rendering_separators() -> None:
    # Multi-file diff where inter-file \n\n and intra-file \n separators push tight budgets.
    multi_diff = "".join(
        f"diff --git a/docs/file_{i}.md b/docs/file_{i}.md\n"
        f"--- a/docs/file_{i}.md\n"
        f"+++ b/docs/file_{i}.md\n"
        "@@ -1,1 +1,2 @@\n"
        " alpha\n"
        f"+beta_{i}\n"
        for i in range(6)
    )
    full = diff_pack.pack_diff(multi_diff, token_budget=4000)
    full_tokens = diff_pack.estimate_tokens(full["rendered"])
    assert full["used_tokens"] == full_tokens

    # Check tight budgets right around the boundary: rendered tokens must NEVER exceed token_budget.
    for budget in range(diff_pack.MIN_TOKEN_BUDGET, full_tokens + 5):
        packed = diff_pack.pack_diff(multi_diff, token_budget=budget, strict_security_budget=False)
        actual_rendered_tokens = diff_pack.estimate_tokens(packed["rendered"])
        assert actual_rendered_tokens == packed["used_tokens"]
        assert actual_rendered_tokens <= budget
        assert packed["within_budget"] is True


def test_copilot_dedup_rejects_non_advancing_rounds() -> None:
    f = diff_pack.parse_finding(
        {
            "path": "src/safo/auth_guard.py",
            "symbol": "verify_token",
            "line_start": 10,
            "line_end": 12,
            "severity": "high",
            "rule_class": "O1",
            "message": "Finding",
        }
    )
    r1 = diff_pack.deduplicate_findings([f], current_round=1)
    assert r1["entries"][diff_pack.finding_fingerprint(f)]["state"] == "new"

    # Re-running the same round must fail closed instead of mutating new -> repeat.
    with pytest.raises(diff_pack.DiffPackError, match="advance strictly"):
        diff_pack.deduplicate_findings([f], prior_store=r1, current_round=1)

    r2 = diff_pack.deduplicate_findings([f], prior_store=r1, current_round=2)
    # Earlier round must also fail closed.
    with pytest.raises(diff_pack.DiffPackError, match="advance strictly"):
        diff_pack.deduplicate_findings([f], prior_store=r2, current_round=1)


def test_copilot_handoff_envelope_omitted_optional_fields_round_trip(tmp_path: Path) -> None:
    # Envelope omitting optional top-level fields and TestResult.summary must parse and write cleanly.
    minimal_doc: dict[str, Any] = {
        "schema_version": handoff_envelope.ENVELOPE_SCHEMA_VERSION,
        "format": handoff_envelope.ENVELOPE_FORMAT,
        "stage": "implementer",
        "target_stage": "reviewer",
        "issue": "ChiefGyk3D/scrum-around-and-find-out#1306",
        "commit_sha": COMMIT_A,
        "changed_files": ["src/safo/handoff_envelope.py"],
        "test_results": [{"command": "pytest", "exit_code": 0, "passed": True}],
        "cleanup": {"removed": [], "kept": ["src/safo/handoff_envelope.py"]},
        "cia_impact": {
            "confidentiality": "none",
            "integrity": "sha256 sealed",
            "availability": "offline",
            "hardening_level": "Tier-0",
        },
        "local_llm": "n/a - code and implementation work",
        "created_at": "2026-12-30T05:00:00Z",
        "attempt": 1,
    }
    minimal_doc["envelope_sha256"] = handoff_envelope.compute_envelope_sha256(minimal_doc)
    parsed = handoff_envelope.parse_handoff_envelope(minimal_doc)
    assert parsed.to_dict() == minimal_doc
    for omitted in ("review_verdict", "stop_rule", "finding_fingerprints", "notes"):
        assert omitted not in parsed.to_dict()
    assert "summary" not in parsed.to_dict()["test_results"][0]

    out_path = tmp_path / "minimal.json"
    handoff_envelope.write_handoff_envelope(out_path, parsed)
    reloaded = handoff_envelope.load_handoff_envelope(out_path, expected_commit_sha=COMMIT_A)
    assert reloaded == parsed
    assert reloaded.to_dict() == minimal_doc

    # Envelope explicitly including default optional values must also round-trip cleanly.
    explicit_doc = dict(minimal_doc)
    explicit_doc["notes"] = ""
    explicit_doc["finding_fingerprints"] = []
    explicit_doc["test_results"] = [{"command": "pytest", "exit_code": 0, "passed": True, "summary": ""}]
    explicit_doc["envelope_sha256"] = handoff_envelope.compute_envelope_sha256(explicit_doc)
    parsed_explicit = handoff_envelope.parse_handoff_envelope(explicit_doc)
    assert parsed_explicit.to_dict() == explicit_doc
    out_explicit = tmp_path / "explicit.json"
    handoff_envelope.write_handoff_envelope(out_explicit, parsed_explicit)
    assert handoff_envelope.load_handoff_envelope(out_explicit).to_dict() == explicit_doc
