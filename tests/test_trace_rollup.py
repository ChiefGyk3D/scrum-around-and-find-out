# SPDX-License-Identifier: Apache-2.0
"""Tests for offline, counts-only parent-to-child trace and cost rollup aggregation (#1283)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from safo.trace_rollup import (
    MAX_FILE_BYTES,
    MAX_LINE_BYTES,
    MAX_LINES,
    MAX_TREE_DEPTH,
    SCHEMA_VERSION,
    aggregate_ledgers,
    export_fafo_rollup_json,
    weighted_tokens,
)


def _write_jsonl(path: Path, rows: list[dict[str, object] | str]) -> Path:
    lines = [row if isinstance(row, str) else json.dumps(row) for row in rows]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_multi_runner_tree_rollup_by_session_and_issue(tmp_path: Path) -> None:
    issue_ref = "ChiefGyk3D/scrum-around-and-find-out#1283"
    agy_log = _write_jsonl(
        tmp_path / "agy-runs.jsonl",
        [
            {
                "run": "aaaa1111aaaa1111aaaa1111aaaa1111",
                "status": "started",
                "ts": "2026-12-20T10:00:00Z",
                "session_id": "sess-lead-01",
                "issue": issue_ref,
                "seconds": 0.0,
            },
            {
                "run": "aaaa1111aaaa1111aaaa1111aaaa1111",
                "status": "finished",
                "ts": "2026-12-20T10:00:20Z",
                "session_id": "sess-lead-01",
                "issue": issue_ref,
                "seconds": 20.0,
                "input_tokens": 1000,
                "cache_read_tokens": 500,
                "output_tokens": 200,
            },
            {
                "run": "bbbb2222bbbb2222bbbb2222bbbb2222",
                "parent_run_id": "aaaa1111aaaa1111aaaa1111aaaa1111",
                "status": "started",
                "ts": "2026-12-20T10:00:02Z",
                "seconds": 0.0,
            },
            {
                "run": "bbbb2222bbbb2222bbbb2222bbbb2222",
                "parent_run_id": "aaaa1111aaaa1111aaaa1111aaaa1111",
                "status": "finished",
                "ts": "2026-12-20T10:00:12Z",
                "input_tokens": 400,
                "output_tokens": 100,
            },
        ],
    )
    codex_log = _write_jsonl(
        tmp_path / "codex-runs.jsonl",
        [
            {
                "run": "cccc3333cccc3333cccc3333cccc3333",
                "parent_run_id": "aaaa1111aaaa1111aaaa1111aaaa1111",
                "status": "started",
                "ts": "2026-12-20T10:00:05Z",
                "class": "implementer",
                "seconds": 0.0,
            },
            {
                "run": "cccc3333cccc3333cccc3333cccc3333",
                "parent_run_id": "aaaa1111aaaa1111aaaa1111aaaa1111",
                "status": "finished",
                "ts": "2026-12-20T10:00:19Z",
                "class": "implementer",
                "seconds": 14.5,
                "usage": {
                    "input_tokens": 800,
                    "cached_input_tokens": 200,
                    "output_tokens": 150,
                },
            },
            {
                "run": "dddd4444dddd4444dddd4444dddd4444",
                "parent_run_id": "cccc3333cccc3333cccc3333cccc3333",
                "status": "finished",
                "ts": "2026-12-20T10:00:25Z",
                "class": "security",
                "seconds": 6.0,
                "input_tokens": 300,
                "output_tokens": 50,
            },
        ],
    )
    local_log = _write_jsonl(
        tmp_path / "calls.jsonl",
        [
            {
                "kind": "call",
                "id": "local-call-01",
                "parent_run_id": "bbbb2222bbbb2222bbbb2222bbbb2222",
                "status": "ok",
                "ts": "2026-12-20T10:00:08Z",
                "duration_ms": 2500,
                "prompt_eval_count": 200,
                "eval_count": 40,
            },
            {
                "kind": "outcome",
                "id": "local-call-01",
                "outcome": "accepted",
                "ts": "2026-12-20T10:00:09Z",
            },
        ],
    )

    result = aggregate_ledgers(agy_path=agy_log, codex_path=codex_log, llm_local_path=local_log)
    exported = export_fafo_rollup_json(result)

    assert exported["schema_version"] == SCHEMA_VERSION
    totals = exported["totals"]
    assert totals["run_count"] == 5
    assert totals["worker_counts_by_runner"] == {"antigravity": 2, "codex": 2, "llm_local": 1}
    assert totals["input_tokens"] == 1000 + 400 + 800 + 300 + 200
    assert totals["cache_read_tokens"] == 500 + 200
    assert totals["output_tokens"] == 200 + 100 + 150 + 50 + 40
    assert totals["weighted_tokens"] == weighted_tokens(2700, 540, 700, 0)
    # bbbb2222 has no finished seconds field -> computed from ts_end - ts_start = 10.0s
    assert totals["wall_seconds"] == 20.0 + 10.0 + 14.5 + 6.0 + 2.5
    assert totals["orphan_count"] == 0
    assert totals["incomplete_count"] == 0
    assert totals["skipped_lines"] == 0
    assert totals["refused_files"] == 0

    assert len(exported["trees"]) == 1
    root = exported["trees"][0]
    assert root["run_id"] == "aaaa1111aaaa1111aaaa1111aaaa1111"
    assert root["subtree_metrics"]["run_count"] == 5
    assert len(root["children"]) == 2

    # Children inherited session_id and issue from root
    assert "sess-lead-01" in exported["by_session"]
    assert exported["by_session"]["sess-lead-01"]["run_count"] == 5
    assert exported["by_session"]["sess-lead-01"]["root_run_ids"] == ["aaaa1111aaaa1111aaaa1111aaaa1111"]
    assert issue_ref in exported["by_issue"]
    assert exported["by_issue"][issue_ref]["run_count"] == 5
    assert exported["by_issue"][issue_ref]["session_ids"] == ["sess-lead-01"]


def test_paired_dedup_does_not_double_count_and_flags_incomplete_and_orphans(tmp_path: Path) -> None:
    agy_log = _write_jsonl(
        tmp_path / "agy-runs.jsonl",
        [
            {
                "run": "root-01",
                "status": "started",
                "ts": "2026-12-20T11:00:00Z",
                "session_id": "sess-02",
                "input_tokens": 100,
                "output_tokens": 10,
            },
            {
                "run": "root-01",
                "status": "finished",
                "ts": "2026-12-20T11:00:15Z",
                "session_id": "sess-02",
                "input_tokens": 100,
                "output_tokens": 10,
            },
            {
                "run": "unfinished-01",
                "parent_run_id": "root-01",
                "status": "started",
                "ts": "2026-12-20T11:00:05Z",
                "seconds": 0.0,
            },
        ],
    )
    codex_log = _write_jsonl(
        tmp_path / "codex-runs.jsonl",
        [
            {
                "run": "orphan-missing-parent",
                "parent_run_id": "nonexistent-parent-99",
                "status": "finished",
                "ts": "2026-12-20T11:00:10Z",
                "session_id": "sess-02",
                "seconds": 3.5,
                "input_tokens": 50,
                "output_tokens": 20,
            },
            {
                "run": "cycle-a",
                "parent_run_id": "cycle-b",
                "status": "finished",
                "ts": "2026-12-20T11:00:11Z",
                "seconds": 1.0,
            },
            {
                "run": "cycle-b",
                "parent_run_id": "cycle-a",
                "status": "finished",
                "ts": "2026-12-20T11:00:12Z",
                "seconds": 1.0,
            },
        ],
    )

    exported = export_fafo_rollup_json(aggregate_ledgers(agy_path=agy_log, codex_path=codex_log))
    totals = exported["totals"]

    assert totals["run_count"] == 5
    # root-01 was not double-counted across started + finished
    assert totals["input_tokens"] == 150
    assert totals["output_tokens"] == 30
    assert totals["wall_seconds"] == 15.0 + 3.5 + 1.0 + 1.0
    assert totals["incomplete_count"] == 1
    assert totals["orphan_count"] == 3

    incomplete_ids = [item["run_id"] for item in exported["incomplete_runs"]]
    assert incomplete_ids == ["unfinished-01"]

    orphan_reasons = {item["run_id"]: item["orphan_reason"] for item in exported["orphans"]}
    assert orphan_reasons == {
        "orphan-missing-parent": "missing_parent",
        "cycle-a": "cycle",
        "cycle-b": "cycle",
    }


def test_refuses_symlinks_fifos_oversized_and_counts_corrupt_and_duplicate_key_lines(tmp_path: Path) -> None:
    real_file = _write_jsonl(tmp_path / "real.jsonl", [{"run": "r1", "status": "finished"}])
    symlink_path = tmp_path / "agy-symlink.jsonl"
    symlink_path.symlink_to(real_file)

    fifo_path = tmp_path / "codex-fifo.jsonl"
    os.mkfifo(fifo_path)

    oversized_path = tmp_path / "oversized.jsonl"
    oversized_path.write_text('{"run": "r1", "status": "finished"}\n' * 40, encoding="utf-8")

    # Symlink + FIFO + oversized all refused cleanly
    refused = export_fafo_rollup_json(
        aggregate_ledgers(
            agy_path=symlink_path,
            codex_path=fifo_path,
            llm_local_path=oversized_path,
            max_file_bytes=256,
        )
    )
    assert refused["sources"]["antigravity"]["status"] == "refused:symlink"
    assert refused["sources"]["codex"]["status"] == "refused:not_regular_file"
    assert refused["sources"]["llm_local"]["status"] == "refused:oversized_file"
    assert refused["totals"]["refused_files"] == 3
    assert refused["totals"]["run_count"] == 0

    # Corrupt JSON, duplicate key, non-dict, oversized line, and invalid run_id are skipped and counted
    mixed_log = _write_jsonl(
        tmp_path / "mixed.jsonl",
        [
            "{not valid json",
            '{"run": "dup1", "run": "dup2", "status": "finished"}',
            "[1, 2, 3]",
            '{"run": "../etc/passwd", "status": "finished"}',
            '{"run": "valid-1", "status": "finished", "seconds": 2.0, "pad": "' + ("x" * 600) + '"}',
            {"run": "good-run-1", "status": "finished", "seconds": 4.0, "input_tokens": 25},
        ],
    )
    res = export_fafo_rollup_json(aggregate_ledgers(agy_path=mixed_log, max_line_bytes=256))
    assert res["sources"]["antigravity"]["status"] == "ok"
    assert res["totals"]["run_count"] == 1
    assert res["totals"]["skipped_lines"] == 5
    assert res["totals"]["input_tokens"] == 25

    # Physical line cap stops on malformed/blank floods and marks truncated
    flood_log = tmp_path / "flood.jsonl"
    flood_log.write_text("\n" * 20 + '{"run": "after-cap", "status": "finished"}\n', encoding="utf-8")
    flood_res = export_fafo_rollup_json(aggregate_ledgers(agy_path=flood_log, max_lines=5))
    assert flood_res["sources"]["antigravity"]["truncated"] is True
    assert flood_res["totals"]["run_count"] == 0
    assert flood_res["totals"]["skipped_lines"] == 1


def test_privacy_canary_never_leaks_prompts_paths_hostnames_or_titles(tmp_path: Path) -> None:
    # Build synthetic canaries via runtime concatenation so hygiene/secret scans stay clean.
    prompt_canary = "CANARY_" + "PROMPT_" + "SECRET_9911"
    path_canary = "/" + "private" + "/worktree/" + "secret_file.py"
    host_canary = "workstation-" + "alpha." + "corp." + "example"
    title_canary = "Confidential " + "Incident " + "Title 42"

    agy_log = _write_jsonl(
        tmp_path / "agy-runs.jsonl",
        [
            {
                "run": "clean-run-01",
                "session_id": "clean-sess-01",
                "issue": "https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1283",
                "status": "finished",
                "seconds": 5.0,
                "input_tokens": 100,
                "prompt": prompt_canary,
                "cwd": path_canary,
                "hostname": host_canary,
                "title": title_canary,
            },
            {
                "run": path_canary,
                "session_id": host_canary,
                "status": "finished",
                "prompt": prompt_canary,
            },
            {
                "run": prompt_canary,
                "session_id": prompt_canary,
                "status": "finished",
            },
        ],
    )
    symlink_secret_path = tmp_path / ("secret_" + "canary_" + "link.jsonl")
    symlink_secret_path.symlink_to(agy_log)

    exported = export_fafo_rollup_json(aggregate_ledgers(agy_path=agy_log, codex_path=symlink_secret_path))
    serialized = json.dumps(exported, sort_keys=True)

    for canary in (prompt_canary, path_canary, host_canary, title_canary, symlink_secret_path.name):
        assert canary not in serialized

    assert exported["totals"]["run_count"] == 1
    assert exported["totals"]["skipped_lines"] == 2
    assert exported["totals"]["refused_files"] == 1
    assert "ChiefGyk3D/scrum-around-and-find-out#1283" in exported["by_issue"]


def test_orphan_descendants_invalid_parent_id_and_depth_cap_are_surfaced(tmp_path: Path) -> None:
    agy_log = _write_jsonl(
        tmp_path / "agy-runs.jsonl",
        [
            {"run": "orphan-parent", "parent_run_id": "missing-99", "status": "finished", "seconds": 1.0},
            {"run": "child-of-orphan", "parent_run_id": "orphan-parent", "status": "finished", "seconds": 2.0},
            {"run": "child-of-cycle", "parent_run_id": "cyc-1", "status": "finished", "seconds": 1.0},
            {"run": "cyc-1", "parent_run_id": "cyc-2", "status": "finished", "seconds": 1.0},
            {"run": "cyc-2", "parent_run_id": "cyc-1", "status": "finished", "seconds": 1.0},
            {"run": "bad-parent-child", "parent_run_id": "../escape/path", "status": "finished", "seconds": 3.0},
            {"run": "late-bad-parent", "parent_run_id": "d1", "status": "started", "seconds": 0.0},
            {"run": "late-bad-parent", "parent_run_id": "../later/bad", "status": "finished", "seconds": 1.0},
            {"run": "d1", "status": "finished", "seconds": 1.0},
            {"run": "d2", "parent_run_id": "d1", "status": "finished", "seconds": 1.0},
            {"run": "d3", "parent_run_id": "d2", "status": "finished", "seconds": 1.0},
            {"run": "d4", "parent_run_id": "d3", "status": "finished", "seconds": 1.0},
        ],
    )
    exported = export_fafo_rollup_json(aggregate_ledgers(agy_path=agy_log, max_tree_depth=2))
    # Serializable by json.dumps without RecursionError
    serialized = json.dumps(exported)
    assert "../escape/path" not in serialized
    assert "../later/bad" not in serialized

    assert len(exported["trees"]) == 1
    assert exported["trees"][0]["run_id"] == "d1"
    assert exported["trees"][0]["subtree_metrics"]["run_count"] == 2

    orphan_reasons = {item["run_id"]: item["orphan_reason"] for item in exported["orphans"]}
    assert orphan_reasons == {
        "orphan-parent": "missing_parent",
        "child-of-orphan": "orphan_ancestor",
        "child-of-cycle": "orphan_ancestor",
        "cyc-1": "cycle",
        "cyc-2": "cycle",
        "bad-parent-child": "invalid_parent_id",
        "late-bad-parent": "invalid_parent_id",
        "d3": "max_depth_exceeded",
        "d4": "max_depth_exceeded",
    }
    assert exported["totals"]["run_count"] == 11
    assert exported["totals"]["orphan_count"] == 9


def test_llm_local_production_prompt_tokens_and_eval_tokens(tmp_path: Path) -> None:
    local_log = _write_jsonl(
        tmp_path / "calls.jsonl",
        [
            {
                "kind": "call",
                "id": "local-prod-01",
                "session_id": "sess-local-01",
                "status": "ok",
                "ts": "2026-12-20T12:00:00Z",
                "seconds": 1.25,
                "prompt_tokens": 320,
                "eval_tokens": 85,
            }
        ],
    )
    exported = export_fafo_rollup_json(aggregate_ledgers(llm_local_path=local_log))
    assert exported["totals"]["input_tokens"] == 320
    assert exported["totals"]["output_tokens"] == 85
    assert exported["totals"]["weighted_tokens"] == weighted_tokens(320, 85, 0, 0)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_file_bytes": 0},
        {"max_file_bytes": -1},
        {"max_file_bytes": True},
        {"max_file_bytes": MAX_FILE_BYTES + 1},
        {"max_line_bytes": 0},
        {"max_line_bytes": MAX_LINE_BYTES + 1},
        {"max_lines": 0},
        {"max_lines": MAX_LINES + 1},
        {"max_tree_depth": 0},
        {"max_tree_depth": False},
        {"max_tree_depth": MAX_TREE_DEPTH + 1},
    ],
)
def test_invalid_cap_overrides_raise_value_error(kwargs: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="must be an integer between 1 and"):
        aggregate_ledgers(**kwargs)


def test_cross_runner_run_id_collision_does_not_promote_child_to_session_root(tmp_path: Path) -> None:
    agy_log = _write_jsonl(
        tmp_path / "agy-runs.jsonl",
        [
            {"run": "agy-root-01", "session_id": "sess-b", "status": "finished", "seconds": 2.0},
            {
                "run": "shared-run-01",
                "parent_run_id": "agy-root-01",
                "session_id": "sess-b",
                "status": "finished",
                "seconds": 1.0,
            },
        ],
    )
    codex_log = _write_jsonl(
        tmp_path / "codex-runs.jsonl",
        [
            {"run": "shared-run-01", "session_id": "sess-a", "status": "finished", "seconds": 3.0},
        ],
    )
    exported = export_fafo_rollup_json(aggregate_ledgers(agy_path=agy_log, codex_path=codex_log))
    assert exported["by_session"]["sess-a"]["root_run_ids"] == ["shared-run-01"]
    assert exported["by_session"]["sess-b"]["root_run_ids"] == ["agy-root-01"]


def test_lead_session_rollup_invalid_tokens_and_ambiguous_parent(tmp_path: Path) -> None:
    agy_log = _write_jsonl(
        tmp_path / "agy-runs.jsonl",
        [
            {"run": "lead-root", "session_id": "sess-lead", "status": "finished", "seconds": 5.0, "input_tokens": 100},
            {"run": "ambig-01", "session_id": "sess-x", "status": "finished", "seconds": 1.0},
            {"run": "bad-neg", "status": "finished", "input_tokens": -50},
        ],
    )
    codex_log = _write_jsonl(
        tmp_path / "codex-runs.jsonl",
        [
            {
                "run": "sub-worker",
                "parent_run_id": "lead-root",
                "session_id": "sess-child-separate",
                "status": "finished",
                "seconds": 4.0,
                "input_tokens": 200,
            },
            {"run": "ambig-01", "session_id": "sess-y", "status": "finished", "seconds": 1.0},
            {"run": "child-of-ambig", "parent_run_id": "ambig-01", "status": "finished", "seconds": 2.0},
        ],
    )
    exported = export_fafo_rollup_json(aggregate_ledgers(agy_path=agy_log, codex_path=codex_log))
    # TR-01: sub-worker rolls up under lead-root's session
    assert exported["by_session"]["sess-lead"]["run_count"] == 2
    assert exported["by_session"]["sess-lead"]["input_tokens"] == 300
    assert "sess-child-separate" not in exported["by_session"]
    # TR-02: negative token row is skipped and counted
    assert exported["totals"]["skipped_lines"] == 1
    assert exported["totals"]["run_count"] == 5
    # TR-03: child of ambiguous cross-runner parent ID is flagged as orphan
    orphan_reasons = {item["run_id"]: item["orphan_reason"] for item in exported["orphans"]}
    assert orphan_reasons == {"child-of-ambig": "ambiguous_parent"}
