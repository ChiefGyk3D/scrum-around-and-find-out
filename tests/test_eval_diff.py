# SPDX-License-Identifier: Apache-2.0
"""Tests for `safo-eval snapshot` and `safo-eval diff` immutable side-by-side comparisons (#1307, #1290)."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any

import pytest

from safo import eval_diff, localeval


def _write_runs(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    path.chmod(0o600)


def _sample_run(
    fixture: str,
    task: str,
    model: str,
    *,
    passed: bool,
    recall: float,
    latency_s: float,
    eval_tokens: int,
    call_seconds: float,
    cost_usd: float = 0.0,
    reasons: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "fixture": fixture,
        "task": task,
        "model": model,
        "status": "ok",
        "ts": "2026-12-29T16:00:00Z",
        "latency_s": latency_s,
        "eval_tokens": eval_tokens,
        "call_seconds": call_seconds,
        "cost_usd": cost_usd,
        "score": {
            "passed": passed,
            "recall": recall,
            "facts_missed": [] if passed else ["fact-1"],
            "forbidden_hits": [],
            "format_ok": True,
            "length_ok": True,
            "reasons": reasons or ([] if passed else ["recall"]),
        },
    }


def test_snapshot_and_side_by_side_diff_qwen4_vs_gemma4(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    base_runs = tmp_path / "gemma4.jsonl"
    cand_runs = tmp_path / "qwen4.jsonl"
    _write_runs(
        base_runs,
        [
            _sample_run(
                "issue-draft/01",
                "issue-draft",
                "gemma4:12b",
                passed=True,
                recall=1.0,
                latency_s=4.0,
                eval_tokens=200,
                call_seconds=4.0,
                cost_usd=0.0,
            ),
            _sample_run(
                "pr-summary/01",
                "pr-summary",
                "gemma4:12b",
                passed=False,
                recall=0.5,
                latency_s=5.0,
                eval_tokens=250,
                call_seconds=5.0,
                cost_usd=0.0,
            ),
            _sample_run(
                "ci-log-digest/01",
                "ci-log-digest",
                "gemma4:12b",
                passed=True,
                recall=0.9,
                latency_s=3.0,
                eval_tokens=150,
                call_seconds=3.0,
                cost_usd=0.0,
            ),
        ],
    )
    _write_runs(
        cand_runs,
        [
            _sample_run(
                "issue-draft/01",
                "issue-draft",
                "qwen4:35b",
                passed=True,
                recall=1.0,
                latency_s=2.0,
                eval_tokens=220,
                call_seconds=2.0,
                cost_usd=0.0,
            ),
            _sample_run(
                "pr-summary/01",
                "pr-summary",
                "qwen4:35b",
                passed=True,
                recall=0.95,
                latency_s=2.5,
                eval_tokens=250,
                call_seconds=2.5,
                cost_usd=0.0,
            ),
            _sample_run(
                "ci-log-digest/01",
                "ci-log-digest",
                "qwen4:35b",
                passed=False,
                recall=0.6,
                latency_s=1.5,
                eval_tokens=120,
                call_seconds=1.5,
                cost_usd=0.0,
                reasons=["recall"],
            ),
        ],
    )

    snap_a = tmp_path / "snap-gemma4.json"
    snap_b = tmp_path / "snap-qwen4.json"
    assert (
        localeval.entry(
            [
                "snapshot",
                "--runs",
                str(base_runs),
                "--out",
                str(snap_a),
                "--quant",
                "Q4_K_M",
                "--context-length",
                "131072",
                "--label",
                "gemma4-baseline",
                "--json",
            ]
        )
        == 0
    )
    snap_a_out = json.loads(capsys.readouterr().out)
    assert snap_a_out["command"] == "safo-eval snapshot"
    assert stat.S_IMODE(snap_a.stat().st_mode) == 0o600

    assert (
        localeval.entry(
            [
                "snapshot",
                "--runs",
                str(cand_runs),
                "--out",
                str(snap_b),
                "--quant",
                "Q4_K_M",
                "--context-length",
                "262144",
                "--label",
                "qwen4-candidate",
            ]
        )
        == 0
    )
    capsys.readouterr()

    out_file = tmp_path / "diff-out.json"
    assert localeval.entry(["diff", str(snap_a), str(snap_b), "--json", "--out", str(out_file)]) == 0
    raw = capsys.readouterr().out
    assert "::" not in raw
    diff = json.loads(raw)
    assert diff["schema_version"] == 1
    assert diff["command"] == "safo-eval diff"
    assert diff["ok"] is True
    assert diff["baseline"]["model"] == "gemma4:12b"
    assert diff["candidate"]["model"] == "qwen4:35b"
    assert diff["deltas"]["context_length_delta"] == 131072
    assert diff["deltas"]["median_latency_delta_s"] == -2.0
    assert diff["deltas"]["median_tok_per_s_delta"] == 50.0
    assert diff["counts"]["regressions"] == 1
    assert diff["counts"]["improvements"] == 1
    assert diff["counts"]["both_pass"] == 1
    assert diff["regressions"][0]["case_id"] == "ci-log-digest/01"
    assert diff["improvements"][0]["case_id"] == "pr-summary/01"
    assert stat.S_IMODE(out_file.stat().st_mode) == 0o600

    # --fail-on-regression exits 1 when any passing case regresses
    assert localeval.entry(["diff", str(snap_a), str(snap_b), "--fail-on-regression"]) == 1
    text_out = capsys.readouterr().out
    assert "\u2014" not in text_out
    assert "ci-log-digest/01" in text_out
    assert "pr-summary/01" in text_out


def test_diff_direct_multi_model_jsonl_selection(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    combined = tmp_path / "combined.jsonl"
    _write_runs(
        combined,
        [
            _sample_run(
                "issue-draft/01",
                "issue-draft",
                "gemma4:12b",
                passed=False,
                recall=0.6,
                latency_s=3.0,
                eval_tokens=100,
                call_seconds=2.0,
            ),
            _sample_run(
                "issue-draft/01",
                "issue-draft",
                "qwen4:35b",
                passed=True,
                recall=1.0,
                latency_s=2.0,
                eval_tokens=100,
                call_seconds=1.0,
            ),
        ],
    )
    # Ambiguous without --model-a/--model-b fails closed with exit 2
    assert localeval.entry(["diff", str(combined), str(combined)]) == 2
    capsys.readouterr()

    # Selecting models explicitly succeeds and reports 0 regressions, 1 improvement
    assert (
        localeval.entry(
            [
                "diff",
                str(combined),
                str(combined),
                "--model-a",
                "gemma4:12b",
                "--model-b",
                "qwen4:35b",
                "--fail-on-regression",
                "--json",
            ]
        )
        == 0
    )
    doc = json.loads(capsys.readouterr().out)
    assert doc["counts"]["regressions"] == 0
    assert doc["counts"]["improvements"] == 1


def test_hostile_tampered_symlink_fifo_and_duplicate_key_snapshots_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    runs = tmp_path / "runs.jsonl"
    _write_runs(
        runs,
        [
            _sample_run(
                "issue-draft/01",
                "issue-draft",
                "gemma4:12b",
                passed=True,
                recall=1.0,
                latency_s=1.0,
                eval_tokens=50,
                call_seconds=1.0,
            )
        ],
    )
    snap = tmp_path / "snap.json"
    doc = eval_diff.build_snapshot_doc(runs, label="clean")
    eval_diff.write_snapshot(snap, doc)

    # 1. Tampered snapshot_sha256 fails closed
    tampered = tmp_path / "tampered.json"
    bad_doc = dict(doc)
    bad_cases = list(bad_doc["cases"])
    bad_cases[0] = {**bad_cases[0], "passed": False}
    bad_doc["cases"] = bad_cases
    tampered.write_text(json.dumps(bad_doc), encoding="utf-8")
    tampered.chmod(0o600)
    assert localeval.entry(["diff", str(snap), str(tampered)]) == 2
    assert "integrity" in capsys.readouterr().err.lower()

    # 2. Symlink input refused
    link = tmp_path / "link.json"
    link.symlink_to(snap)
    assert localeval.entry(["diff", str(link), str(snap)]) == 2
    capsys.readouterr()

    # 3. FIFO input refused without hanging
    fifo = tmp_path / "fifo.json"
    os.mkfifo(fifo, 0o600)
    assert localeval.entry(["diff", str(fifo), str(snap)]) == 2
    capsys.readouterr()

    # 4. World-writable input refused
    world = tmp_path / "world.json"
    world.write_text(snap.read_text(encoding="utf-8"), encoding="utf-8")
    world.chmod(0o666)
    assert localeval.entry(["diff", str(world), str(snap)]) == 2
    capsys.readouterr()

    # 5. Duplicate keys in snapshot JSON refused
    dup = tmp_path / "dup.json"
    dup.write_text(
        '{"model": "a", "model": "b", "cases": [{"case_id": "1", "task": "issue-draft", "passed": true}]}\n',
        encoding="utf-8",
    )
    dup.chmod(0o600)
    assert localeval.entry(["diff", str(dup), str(snap)]) == 2
    capsys.readouterr()

    # 6. Symlink --out target refused
    out_target = tmp_path / "real_out.json"
    out_target.write_text("keep", encoding="utf-8")
    out_target.chmod(0o600)
    out_link = tmp_path / "out_link.json"
    out_link.symlink_to(out_target)
    assert localeval.entry(["diff", str(snap), str(snap), "--out", str(out_link)]) == 2
    assert out_target.read_text(encoding="utf-8") == "keep"

    # 7. Finding 1: stripped snapshot_sha256 on sealed safo-eval-snapshot-1 fails closed
    stripped = tmp_path / "stripped.json"
    no_sha_doc = {k: v for k, v in doc.items() if k != "snapshot_sha256"}
    stripped.write_text(json.dumps(no_sha_doc), encoding="utf-8")
    stripped.chmod(0o600)
    assert localeval.entry(["diff", str(snap), str(stripped)]) == 2
    assert "integrity" in capsys.readouterr().err.lower()

    # 7b. Round 2 Finding 1: stripping BOTH format and snapshot_sha256 fails closed too
    stripped_both = tmp_path / "stripped_both.json"
    no_both_doc = {k: v for k, v in doc.items() if k not in ("format", "snapshot_sha256")}
    stripped_both.write_text(json.dumps(no_both_doc), encoding="utf-8")
    stripped_both.chmod(0o600)
    assert localeval.entry(["diff", str(snap), str(stripped_both)]) == 2
    assert "format" in capsys.readouterr().err.lower()

    # 8. Finding 5: duplicate case_id in a single snapshot fails closed
    dup_case_runs = tmp_path / "dup_cases.jsonl"
    _write_runs(
        dup_case_runs,
        [
            _sample_run(
                "issue-draft/01",
                "issue-draft",
                "gemma4:12b",
                passed=True,
                recall=1.0,
                latency_s=1.0,
                eval_tokens=50,
                call_seconds=1.0,
            ),
            _sample_run(
                "issue-draft/01",
                "issue-draft",
                "gemma4:12b",
                passed=False,
                recall=0.2,
                latency_s=2.0,
                eval_tokens=50,
                call_seconds=2.0,
            ),
        ],
    )
    assert localeval.entry(["diff", str(snap), str(dup_case_runs)]) == 2
    assert "duplicate case_id" in capsys.readouterr().err.lower()

    # 9. Finding 9: snapshot refuses to overwrite existing file by default; --overwrite allows replacement
    original_bytes = snap.read_bytes()
    assert localeval.entry(["snapshot", "--runs", str(runs), "--out", str(snap), "--label", "second"]) == 2
    assert "overwrite" in capsys.readouterr().err.lower()
    assert snap.read_bytes() == original_bytes
    assert (
        localeval.entry(["snapshot", "--runs", str(runs), "--out", str(snap), "--label", "second", "--overwrite"]) == 0
    )
    capsys.readouterr()
    reloaded = eval_diff.load_snapshot(snap)
    assert reloaded.label == "second"


def test_diff_treats_busy_candidate_as_inconclusive_not_regression(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    base_runs = tmp_path / "base.jsonl"
    cand_runs = tmp_path / "cand.jsonl"
    _write_runs(
        base_runs,
        [
            _sample_run(
                "issue-draft/01",
                "issue-draft",
                "gemma4:12b",
                passed=True,
                recall=1.0,
                latency_s=2.0,
                eval_tokens=100,
                call_seconds=2.0,
            )
        ],
    )
    _write_runs(
        cand_runs,
        [
            {
                "fixture": "issue-draft/01",
                "task": "issue-draft",
                "model": "qwen4:35b",
                "status": "busy",
                "ts": "2026-12-29T16:00:00Z",
                "latency_s": 0.5,
            }
        ],
    )
    assert localeval.entry(["diff", str(base_runs), str(cand_runs), "--fail-on-regression", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["counts"]["regressions"] == 0
    assert doc["counts"]["inconclusive"] == 1
    assert doc["cases"][0]["status"] == "inconclusive"
