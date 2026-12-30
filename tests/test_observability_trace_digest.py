# SPDX-License-Identifier: Apache-2.0
"""Tests for safo trace, windowed safo hooks status, safo digest --anomalies, and hostile ledger inputs (#1307)."""

from __future__ import annotations

import datetime as dt
import io
import json
import os
from pathlib import Path
from typing import Any

import pytest

from safo import cli, trace
from safo.modes import hooks as hooks_mode
from safo.modes import load_all

NOW = dt.datetime(2026, 12, 29, 18, 0, 0, tzinfo=dt.UTC)


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    path.chmod(0o600)


def _run_safo(argv: list[str], *, env: dict[str, str], now: dt.datetime = NOW) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(argv, env=env, out=out, err=err, now=now)
    return code, out.getvalue(), err.getvalue()


def _base_env(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    home = tmp_path / "home"
    home.mkdir(parents=True, mode=0o700, exist_ok=True)
    state = home / ".local" / "state"
    state.mkdir(parents=True, mode=0o700, exist_ok=True)
    env = {"HOME": str(home), "XDG_STATE_HOME": str(state), "XDG_CONFIG_HOME": str(home / ".config")}
    return state / "safo", env


def test_modes_registered_and_in_top_level_commands() -> None:
    modes = load_all()
    assert {"trace", "query", "digest"} <= set(modes)
    assert {"trace", "query", "digest"} <= set(hooks_mode.TOP_LEVEL_COMMANDS)
    assert tuple(sorted(modes)) == hooks_mode.TOP_LEVEL_COMMANDS


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("30m", NOW - dt.timedelta(minutes=30)),
        ("24h", NOW - dt.timedelta(hours=24)),
        ("7d", NOW - dt.timedelta(days=7)),
        ("2w", NOW - dt.timedelta(weeks=2)),
        ("2026-12-28", dt.datetime(2026, 12, 28, 0, 0, 0, tzinfo=dt.UTC)),
        ("2026-12-28T12:30:00Z", dt.datetime(2026, 12, 28, 12, 30, 0, tzinfo=dt.UTC)),
    ],
)
def test_parse_since_valid(raw: str, expected: dt.datetime) -> None:
    assert trace.parse_since(raw, NOW) == expected


@pytest.mark.parametrize("raw", ["", "0h", "-5h", "10000d", "bogus", "2027-06-01T00:00:00Z", "24h\n"])
def test_parse_since_rejects_invalid(raw: str) -> None:
    with pytest.raises(trace.ObservabilityError):
        trace.parse_since(raw, NOW)


def test_uniform_json_escapes_double_colons_and_round_trips() -> None:
    raw = trace.format_json_payload(
        "safo trace",
        {"msg": "::error::forged :::quad:::: control\nline"},
        now=NOW,
        ok=True,
    )
    assert "::" not in raw
    assert "\n" not in raw
    parsed = json.loads(raw)
    assert parsed["schema_version"] == 1
    assert parsed["command"] == "safo trace"
    assert parsed["generated_at"] == "2026-12-29T18:00:00Z"
    assert parsed["ok"] is True
    assert parsed["msg"] == "::error::forged :::quad:::: control\nline"


def test_trace_stitches_disconnected_ledgers_and_filters(tmp_path: Path) -> None:
    safo_state, env = _base_env(tmp_path)
    _write_jsonl(
        safo_state / "agy-runs.jsonl",
        [
            {
                "run": "run-lead-1",
                "status": "started",
                "ts": "2026-12-29T16:00:00Z",
                "class": "implementer-gemini",
                "model": "gemini-4-neon-high",
                "client": "antigravity-cli",
                "role": "worker",
                "task_id": "ChiefGyk3D/scrum-around-and-find-out#1307",
                "session_id": "sess-1",
            },
            {
                "run": "run-lead-1",
                "status": "finished",
                "ts": "2026-12-29T16:05:00Z",
                "class": "implementer-gemini",
                "model": "gemini-4-neon-high",
                "client": "antigravity-cli",
                "role": "worker",
                "exit": 0,
                "seconds": 300.0,
                "task_id": "ChiefGyk3D/scrum-around-and-find-out#1307",
                "session_id": "sess-1",
            },
        ],
    )
    _write_jsonl(
        safo_state / "codex-runs.jsonl",
        [
            {
                "run": "run-rev-2",
                "parent_run_id": "run-lead-1",
                "status": "finished",
                "ts": "2026-12-29T16:06:00Z",
                "class": "security",
                "model": "gpt-6-sol",
                "exit": 0,
                "seconds": 45.5,
                "attempt": 2,
                "issue": "ChiefGyk3D/scrum-around-and-find-out#1307",
            },
            {
                "run": "run-old-9",
                "status": "finished",
                "ts": "2026-12-01T10:00:00Z",
                "class": "implementer",
                "model": "gpt-6.3-astra",
                "exit": 0,
                "seconds": 12.0,
                "issue": "ChiefGyk3D/scrum-around-and-find-out#999",
            },
        ],
    )
    _write_jsonl(
        safo_state / "hooks" / "log.jsonl",
        [
            {
                "ts": "2026-12-29T16:02:00",
                "decision": "deny",
                "mode": "block",
                "model": "sonnet",
                "local_reachable": True,
                "local_step": False,
                "na": False,
                "rules": ["no-local-step"],
                "health": "healthy",
                "diagnostic": "",
                "run_id": "run-lead-1",
                "issue": "ChiefGyk3D/scrum-around-and-find-out#1307",
            }
        ],
    )
    _write_jsonl(
        safo_state / "outcomes.jsonl",
        [
            {
                "date": "2026-12-29",
                "card": "https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1307",
                "agent": "antigravity",
                "shape": "code",
                "review_rounds": 2,
                "tokens": 12500,
                "outcome": "accepted",
            }
        ],
    )

    code, out, err = _run_safo(["trace", "--since", "24h", "--issue", "#1307", "--json"], env=env)
    assert code == 0, err
    assert "::" not in out
    payload = json.loads(out)
    assert payload["schema_version"] == 1
    assert payload["command"] == "safo trace"
    assert payload["ok"] is True
    summary = payload["summary"]
    assert summary["total_runs"] == 2
    assert summary["guard_denies"] == 1
    assert summary["retries"] == 2  # 1 retry from attempt=2 + 1 from review_rounds=2
    assert summary["total_tokens"] == 12500
    assert summary["rules_flagged"] == {"no-local-step": 1}

    # Verify hierarchy: issue root -> run-lead-1 -> (guard deny + run-rev-2)
    assert len(payload["roots"]) == 1
    issue_root = payload["roots"][0]
    assert issue_root["node_id"] == "issue:ChiefGyk3D/scrum-around-and-find-out#1307"
    run_node = next(c for c in issue_root["children"] if c["run_id"] == "run-lead-1")
    child_ids = {c["node_id"] for c in run_node["children"]}
    assert "run:run-rev-2" in child_ids
    assert "hooks:1" in child_ids

    # Text mode renders deterministic ASCII tree without em dashes
    code_txt, out_txt, _ = _run_safo(["trace", "--since", "24h", "--issue", "#1307"], env=env)
    assert code_txt == 0
    assert "\u2014" not in out_txt
    assert "SAFO trace:" in out_txt
    assert "run-lead-1" not in out_txt or "antigravity-cli" in out_txt
    assert "guard deny [no-local-step]" in out_txt


def test_trace_handles_parent_cycle_safely(tmp_path: Path) -> None:
    safo_state, env = _base_env(tmp_path)
    _write_jsonl(
        safo_state / "codex-runs.jsonl",
        [
            {"run": "a", "parent_run_id": "b", "status": "finished", "ts": "2026-12-29T17:00:00Z", "class": "review"},
            {"run": "b", "parent_run_id": "a", "status": "finished", "ts": "2026-12-29T17:01:00Z", "class": "review"},
        ],
    )
    code, out, err = _run_safo(["trace", "--json"], env=env)
    assert code == 0, err
    payload = json.loads(out)
    assert payload["summary"]["total_runs"] == 2


def test_hooks_status_windowed_filters_and_json(tmp_path: Path) -> None:
    safo_state, env = _base_env(tmp_path)
    _write_jsonl(
        safo_state / "hooks" / "log.jsonl",
        [
            {
                "ts": "2026-12-20T10:00:00",
                "decision": "deny",
                "mode": "block",
                "model": "sonnet",
                "local_reachable": True,
                "local_step": False,
                "na": False,
                "rules": ["no-issue"],
                "health": "healthy",
                "diagnostic": "",
                "client": "claude",
                "repo": "org/old",
            },
            {
                "ts": "2026-12-29T15:00:00",
                "decision": "deny",
                "mode": "block",
                "model": "sonnet",
                "local_reachable": True,
                "local_step": False,
                "na": False,
                "rules": ["no-local-step", "pace-route"],
                "health": "healthy",
                "diagnostic": "",
                "client": "antigravity",
                "repo": "ChiefGyk3D/scrum-around-and-find-out",
            },
            {
                "ts": "2026-12-29T16:00:00",
                "decision": "allow",
                "mode": "block",
                "model": "sonnet",
                "local_reachable": True,
                "local_step": True,
                "na": False,
                "rules": [],
                "health": "healthy",
                "diagnostic": "",
                "client": "antigravity",
                "repo": "ChiefGyk3D/scrum-around-and-find-out",
            },
        ],
    )

    code, out, err = _run_safo(
        [
            "hooks",
            "status",
            "--since",
            "24h",
            "--client",
            "antigravity",
            "--repo",
            "ChiefGyk3D/scrum-around-and-find-out",
            "--rule",
            "pace-route",
            "--json",
        ],
        env=env,
    )
    assert code == 0, err
    assert "::" not in out
    payload = json.loads(out)
    assert payload["schema_version"] == 1
    assert payload["command"] == "safo hooks status"
    assert payload["total_retained"] == 3
    assert payload["matched"] == 1
    assert payload["decisions"] == {"deny": 1}
    assert payload["rules"] == {"no-local-step": 1, "pace-route": 1}
    assert payload["filters"]["client"] == "antigravity"

    # Text windowed mode works too
    code2, out2, err2 = _run_safo(["hooks", "status", "--since", "24h"], env=env)
    assert code2 == 0, err2
    assert "2 of 3 rows" in out2


def test_digest_anomalies_detects_all_classes_and_attributes_rules(tmp_path: Path) -> None:
    safo_state, env = _base_env(tmp_path)
    hook_rows: list[dict[str, Any]] = []
    # 12 denials on no-local-step on one day for client-locked (triggers client_lockout + rule_deny_spike)
    for i in range(12):
        hook_rows.append(
            {
                "ts": f"2026-12-29T10:{i:02d}:00",
                "decision": "deny",
                "mode": "block",
                "model": "sonnet",
                "local_reachable": True,
                "local_step": False,
                "na": False,
                "rules": ["no-local-step"],
                "health": "healthy",
                "diagnostic": "",
                "client": "locked-client",
            }
        )
    # 6 pace overrides + 1 pace_route_error + 3 oversize + 1 degraded row
    for i in range(6):
        hook_rows.append(
            {
                "ts": f"2026-12-29T11:{i:02d}:00",
                "decision": "allow",
                "mode": "block",
                "model": "sonnet",
                "local_reachable": True,
                "local_step": True,
                "na": False,
                "rules": [],
                "health": "healthy",
                "diagnostic": "",
                "override": True,
                "client": "ok-client",
            }
        )
    for i in range(3):
        hook_rows.append(
            {
                "ts": f"2026-12-29T12:{i:02d}:00",
                "decision": "error",
                "mode": "block",
                "model": None,
                "local_reachable": False,
                "local_step": False,
                "na": False,
                "rules": [],
                "health": "degraded",
                "diagnostic": "input-oversize",
                "client": "ok-client",
            }
        )
    _write_jsonl(safo_state / "hooks" / "log.jsonl", hook_rows)

    # Repeated retry loop in codex-runs
    _write_jsonl(
        safo_state / "codex-runs.jsonl",
        [
            {
                "run": f"retry-{i}",
                "status": "finished",
                "ts": f"2026-12-29T13:0{i}:00Z",
                "class": "implementer",
                "model": "gpt-6.3-astra",
                "exit": 30,
                "attempt": i + 1,
                "issue": "ChiefGyk3D/scrum-around-and-find-out#1307",
            }
            for i in range(3)
        ],
    )
    # Rework spike in outcomes
    _write_jsonl(
        safo_state / "outcomes.jsonl",
        [
            {
                "date": "2026-12-29",
                "card": "https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1307",
                "agent": "codex",
                "shape": "code",
                "review_rounds": 4,
                "outcome": "accepted",
            }
        ],
    )
    # Context bloat in contextrot
    ctx_dir = safo_state / "hooks" / "contextrot"
    ctx_dir.mkdir(parents=True, mode=0o700)
    (ctx_dir / "sess-heavy.json").write_text(
        json.dumps(
            {"session_id": "sess-heavy", "start_ts": 1798500000, "compactions": 3, "turns": 150, "degraded": True}
        ),
        encoding="utf-8",
    )
    (ctx_dir / "sess-heavy.json").chmod(0o600)

    code, out, err = _run_safo(["digest", "--anomalies", "--since", "24h", "--json"], env=env)
    assert code == 0, err
    payload = json.loads(out)
    assert payload["schema_version"] == 1
    assert payload["command"] == "safo digest"
    assert payload["prose_state"] == "disabled"
    assert payload["on_unavailable"] == "degrade_to_deterministic"
    assert payload["prose"] is None

    kinds = {a["kind"] for a in payload["anomalies"]}
    assert {
        "client_lockout",
        "rule_deny_spike",
        "repeated_loop_retries",
        "pace_override_spike",
        "rework_round_spike",
        "context_bloat_spike",
        "degraded_guard_health",
    } <= kinds
    attr_codes = {a["code"] for a in payload["attributions"]}
    assert "no-local-step" in attr_codes
    assert "client_lockout" in attr_codes

    # --fail-on-anomalies exits 1 when anomalies exist
    code_fail, _, _ = _run_safo(["digest", "--anomalies", "--since", "24h", "--fail-on-anomalies"], env=env)
    assert code_fail == 1


def test_digest_prose_six_state_and_on_unavailable_policy(tmp_path: Path) -> None:
    safo_state, env = _base_env(tmp_path)
    # Default degrade_to_deterministic succeeds cleanly with prose_state="unconfigured"
    code, out, err = _run_safo(["digest", "--anomalies", "--prose", "--json"], env=env)
    assert code == 0, err
    payload = json.loads(out)
    assert payload["prose_state"] == "unconfigured"
    assert payload["prose"] is None

    # on_unavailable=fail refuses with exit 2
    code2, _, err2 = _run_safo(
        ["digest", "--anomalies", "--prose", "--on-unavailable", "fail"],
        env=env,
    )
    assert code2 == 2
    assert "unconfigured" in err2

    # Explicit busy / ready via injected provider
    bundle = trace.load_ledgers(safo_state)
    busy_rep = trace.detect_anomalies(
        bundle,
        now=NOW,
        want_prose=True,
        on_unavailable="degrade_to_deterministic",
        prose_provider=lambda _ctx: ("busy", None),
    )
    assert busy_rep["prose_state"] == "busy"
    assert busy_rep["prose"] is None

    ready_rep = trace.detect_anomalies(
        bundle,
        now=NOW,
        want_prose=True,
        prose_provider=lambda _ctx: ("ready", "All systems nominal."),
    )
    assert ready_rep["prose_state"] == "ready"
    assert ready_rep["prose"] == "All systems nominal."


def test_hostile_symlink_fifo_permissions_and_oversize_ledgers_fail_closed(tmp_path: Path) -> None:
    # 1. Symlinked ledger file
    safo_state, env = _base_env(tmp_path / "case1")
    target = tmp_path / "case1" / "secret.txt"
    target.write_text('{"ts":"2026-12-29T17:00:00Z"}\n', encoding="utf-8")
    target.chmod(0o600)
    (safo_state / "hooks").mkdir(parents=True, mode=0o700)
    (safo_state / "hooks" / "log.jsonl").symlink_to(target)
    code, _, err = _run_safo(["trace", "--json"], env=env)
    assert code == 2
    assert "symlink" in err.lower() or "refus" in err.lower()

    # 2. Symlinked parent directory
    safo_state2, env2 = _base_env(tmp_path / "case2")
    real_dir = tmp_path / "case2" / "real_hooks"
    real_dir.mkdir(parents=True, mode=0o700)
    _write_jsonl(real_dir / "log.jsonl", [{"ts": "2026-12-29T17:00:00"}])
    safo_state2.mkdir(parents=True, mode=0o700)
    (safo_state2 / "hooks").symlink_to(real_dir)
    code2, _, err2 = _run_safo(["digest", "--anomalies"], env=env2)
    assert code2 == 2
    assert "symlink" in err2.lower()

    # 3. FIFO at ledger path (must refuse immediately without blocking!)
    safo_state3, env3 = _base_env(tmp_path / "case3")
    (safo_state3 / "hooks").mkdir(parents=True, mode=0o700)
    os.mkfifo(safo_state3 / "hooks" / "log.jsonl", 0o600)
    code3, _, err3 = _run_safo(["hooks", "status", "--since", "24h"], env=env3)
    assert code3 == 2
    assert "non-regular" in err3.lower() or "fifo" in err3.lower()

    # 4. World-writable ledger file
    safo_state4, env4 = _base_env(tmp_path / "case4")
    log4 = safo_state4 / "codex-runs.jsonl"
    _write_jsonl(log4, [{"run": "r1", "status": "finished", "ts": "2026-12-29T17:00:00Z"}])
    log4.chmod(0o666)
    code4, _, err4 = _run_safo(["trace"], env=env4)
    assert code4 == 2
    assert "writable" in err4.lower()

    # 5. Oversized ledger (> max_file_bytes)
    safo_state5, _ = _base_env(tmp_path / "case5")
    big = safo_state5 / "codex-runs.jsonl"
    big.parent.mkdir(parents=True, mode=0o700)
    big.write_bytes(b"x" * 2048)
    big.chmod(0o600)
    with pytest.raises(trace.OversizedLedgerError):
        trace.safe_read_jsonl(big, "codex-runs", max_file_bytes=1024)

    # 6. Parent traversal in --state-dir
    _, env6 = _base_env(tmp_path / "case6")
    code6, _, _ = _run_safo(["trace", "--state-dir", str(tmp_path / ".." / "etc")], env=env6)
    assert code6 == 2


def test_digest_flags_malformed_ledger_lines_and_filters_stale_contextrot(tmp_path: Path) -> None:
    safo_state, env = _base_env(tmp_path)
    # Finding 6: malformed JSONL line must emit high-severity anomaly and cause --fail-on-anomalies exit 1
    hooks_log = safo_state / "hooks" / "log.jsonl"
    hooks_log.parent.mkdir(parents=True, mode=0o700)
    hooks_log.write_text(
        '{"ts":"2026-12-29T17:00:00","decision":"allow","rules":[]}\n{corrupt-json\n', encoding="utf-8"
    )
    hooks_log.chmod(0o600)

    # Finding 7: stale contextrot (months old) and missing start_ts must NOT trigger under --since 24h
    ctx_dir = safo_state / "hooks" / "contextrot"
    ctx_dir.mkdir(parents=True, mode=0o700)
    (ctx_dir / "old.json").write_text(
        json.dumps({"session_id": "old", "start_ts": 1700000000, "compactions": 9, "turns": 500, "degraded": True}),
        encoding="utf-8",
    )
    (ctx_dir / "old.json").chmod(0o600)
    (ctx_dir / "notime.json").write_text(
        json.dumps({"session_id": "notime", "compactions": 9, "turns": 500, "degraded": True}),
        encoding="utf-8",
    )
    (ctx_dir / "notime.json").chmod(0o600)

    code, out, err = _run_safo(["digest", "--anomalies", "--since", "24h", "--fail-on-anomalies", "--json"], env=env)
    assert code == 1, err
    payload = json.loads(out)
    kinds = {a["kind"] for a in payload["anomalies"]}
    assert "malformed_ledger_lines" in kinds
    assert "context_bloat_spike" not in kinds
    assert payload["counts"]["contextrot_sessions"] == 0


def test_safe_read_contextrot_caps_directory_scan_entries(tmp_path: Path) -> None:
    # Finding 8: streaming os.scandir cap sets truncated=True without unbounded reads
    ctx_dir = tmp_path / "contextrot"
    ctx_dir.mkdir(mode=0o700)
    for idx in range(10):
        f = ctx_dir / f"s{idx:02d}.json"
        f.write_text(json.dumps({"session_id": f"s{idx}", "start_ts": 1798560000}), encoding="utf-8")
        f.chmod(0o600)
    res = trace.safe_read_contextrot(ctx_dir, max_files=3, max_scan_entries=5)
    assert res.status == "ok"
    assert res.truncated is True
    assert len(res.rows) <= 3


def test_digest_flags_truncated_ledger_as_high_anomaly(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Round 2 Finding 2: truncated ledgers emit high-severity truncated_ledger anomaly and fail --fail-on-anomalies
    safo_state, env = _base_env(tmp_path)
    _write_jsonl(
        safo_state / "hooks" / "log.jsonl",
        [
            {"ts": "2026-12-29T17:00:00", "decision": "allow", "rules": [], "health": "healthy"},
            {"ts": "2026-12-29T17:01:00", "decision": "allow", "rules": [], "health": "healthy"},
            {"ts": "2026-12-29T17:02:00", "decision": "allow", "rules": [], "health": "healthy"},
        ],
    )
    bundle = trace.load_ledgers(safo_state, max_rows=2)
    assert bundle.hooks.truncated is True
    report = trace.detect_anomalies(bundle, now=NOW, since="24h")
    kinds = {a["kind"] for a in report["anomalies"]}
    assert "truncated_ledger" in kinds
    assert any(a["code"] == "truncated_ledger" for a in report["attributions"])

    # Also verify CLI --fail-on-anomalies exits 1 when a ledger is truncated
    monkeypatch.setattr(trace, "MAX_ROWS_PER_LEDGER", 2)
    orig_load = trace.load_ledgers
    monkeypatch.setattr(trace, "load_ledgers", lambda root: orig_load(root, max_rows=2))
    code, out, err = _run_safo(["digest", "--anomalies", "--since", "24h", "--fail-on-anomalies", "--json"], env=env)
    assert code == 1, err
    doc = json.loads(out)
    assert any(a["kind"] == "truncated_ledger" and a["severity"] == "high" for a in doc["anomalies"])


def test_trace_inherits_issue_for_linked_children_and_handles_deep_chain(tmp_path: Path) -> None:
    safo_state, env = _base_env(tmp_path)
    # Linked child run & guard row omit their own issue/session but attach to root-1 which carries both
    _write_jsonl(
        safo_state / "codex-runs.jsonl",
        [
            {
                "run": "root-1",
                "status": "finished",
                "ts": "2026-12-29T16:00:00Z",
                "class": "implementer",
                "issue": "ChiefGyk3D/scrum-around-and-find-out#1307",
                "session_id": "sess-parent",
            },
            {
                "run": "child-2",
                "parent_run_id": "root-1",
                "status": "finished",
                "ts": "2026-12-29T16:01:00Z",
                "class": "review",
            },
        ],
    )
    _write_jsonl(
        safo_state / "hooks" / "log.jsonl",
        [
            {
                "ts": "2026-12-29T16:01:30",
                "decision": "deny",
                "mode": "block",
                "model": "sonnet",
                "local_reachable": True,
                "local_step": False,
                "na": False,
                "rules": ["no-local-step"],
                "health": "healthy",
                "diagnostic": "",
                "run_id": "child-2",
            }
        ],
    )
    code, out, err = _run_safo(["trace", "--issue", "#1307", "--session", "sess-parent", "--json"], env=env)
    assert code == 0, err
    payload = json.loads(out)
    assert payload["summary"]["total_runs"] == 2
    assert payload["summary"]["guard_denies"] == 1

    # Deep acyclic chain (> default Python recursion limit 1000) caps nesting depth cleanly
    # so both render_trace_text AND format_json_payload + json.loads succeed with zero dropped runs.
    safo_deep, env_deep = _base_env(tmp_path / "deep")
    chain_rows = [
        {
            "run": f"n{i}",
            "parent_run_id": f"n{i - 1}" if i > 0 else "",
            "issue": "ChiefGyk3D/scrum-around-and-find-out#1307" if i == 0 else "",
            "status": "finished",
            "ts": "2026-12-29T17:00:00Z",
            "class": "review",
        }
        for i in range(1200)
    ]
    _write_jsonl(safo_deep / "codex-runs.jsonl", chain_rows)
    bundle_deep = trace.load_ledgers(safo_deep)
    deep_payload = trace.build_trace(bundle_deep, now=NOW, limit=1500)
    rendered_json = trace.format_json_payload("trace", deep_payload, now=NOW)
    parsed_deep = json.loads(rendered_json)
    assert parsed_deep["summary"]["total_runs"] == 1200
    assert parsed_deep["summary"]["depth_capped"] is True
    assert len(parsed_deep["roots"]) == 1
    assert parsed_deep["roots"][0]["kind"] == "issue"
    assert len(parsed_deep["roots"][0]["children"]) > 1

    # Walk parsed JSON iteratively to confirm all 1200 runs are preserved and depth stays bounded
    seen_runs = 0
    max_seen_depth = 0
    stack: list[tuple[dict[str, object], int]] = [(r, 0) for r in parsed_deep["roots"]]
    while stack:
        cur, depth = stack.pop()
        if depth > max_seen_depth:
            max_seen_depth = depth
        if cur.get("kind") == "run":
            seen_runs += 1
        children = cur.get("children")
        if isinstance(children, list):
            for child in children:
                if isinstance(child, dict):
                    stack.append((child, depth + 1))
    assert seen_runs == 1200
    assert max_seen_depth <= trace.MAX_TRACE_DEPTH + 1

    code_d, out_d, err_d = _run_safo(["trace", "--limit", "1500", "--json"], env=env_deep)
    assert code_d == 0, err_d
    assert json.loads(out_d)["summary"]["total_runs"] == 1200
    code_dt, out_dt, err_dt = _run_safo(["trace", "--limit", "1500"], env=env_deep)
    assert code_dt == 0, err_dt
    assert "SAFO trace: 1200 events" in out_dt

    # Two distinct worker ledgers sharing the same run_id with different issues must not collide in anchor_cache
    safo_col, env_col = _base_env(tmp_path / "collide")
    _write_jsonl(
        safo_col / "codex-runs.jsonl",
        [
            {
                "run": "shared-1",
                "status": "finished",
                "ts": "2026-12-29T16:00:00Z",
                "class": "implementer",
                "issue": "ChiefGyk3D/scrum-around-and-find-out#100",
            }
        ],
    )
    _write_jsonl(
        safo_col / "agy-runs.jsonl",
        [
            {
                "run": "shared-1",
                "status": "finished",
                "ts": "2026-12-29T16:05:00Z",
                "class": "review",
                "issue": "ChiefGyk3D/scrum-around-and-find-out#200",
            }
        ],
    )
    code_a, out_a, err_a = _run_safo(["trace", "--issue", "#100", "--json"], env=env_col)
    assert code_a == 0, err_a
    doc_a = json.loads(out_a)
    assert doc_a["summary"]["total_runs"] == 1
    assert doc_a["roots"][0]["issue"] == "ChiefGyk3D/scrum-around-and-find-out#100"

    code_b, out_b, err_b = _run_safo(["trace", "--issue", "#200", "--json"], env=env_col)
    assert code_b == 0, err_b
    doc_b = json.loads(out_b)
    assert doc_b["summary"]["total_runs"] == 1
    assert doc_b["roots"][0]["issue"] == "ChiefGyk3D/scrum-around-and-find-out#200"

    # Unfiltered trace with two ledgers sharing run_id (one without issue, one with #200) must not misgroup
    safo_unf, env_unf = _base_env(tmp_path / "collide_unfiltered")
    _write_jsonl(
        safo_unf / "codex-runs.jsonl",
        [
            {
                "run": "shared-u",
                "status": "finished",
                "ts": "2026-12-29T16:00:00Z",
                "class": "implementer",
            }
        ],
    )
    _write_jsonl(
        safo_unf / "agy-runs.jsonl",
        [
            {
                "run": "shared-u",
                "status": "finished",
                "ts": "2026-12-29T16:05:00Z",
                "class": "review",
                "issue": "ChiefGyk3D/scrum-around-and-find-out#200",
            }
        ],
    )
    code_u, out_u, err_u = _run_safo(["trace", "--json"], env=env_unf)
    assert code_u == 0, err_u
    doc_u = json.loads(out_u)
    assert doc_u["summary"]["total_runs"] == 2
    assert len(doc_u["roots"]) == 2
    issue_roots = [r for r in doc_u["roots"] if r["kind"] == "issue"]
    orphan_roots = [r for r in doc_u["roots"] if r["kind"] == "run"]
    assert len(issue_roots) == 1
    assert len(issue_roots[0]["children"]) == 1
    assert issue_roots[0]["children"][0]["source"] == "agy-runs"
    assert len(orphan_roots) == 1
    assert orphan_roots[0]["source"] == "codex-runs"


def test_digest_cli_wires_local_prose_provider(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from safo import ollama
    from safo.agentsfile import Agent, AgentsFile, Endpoint

    _, env = _base_env(tmp_path)
    ep = Endpoint(
        id="local-box",
        url="http://127.0.0.1:11434",
        roles=("general",),
        models=("gemma4:12b",),
        num_ctx_max=8192,
        think=False,
        backend="ollama",
        timeout_seconds=30,
    )
    fake_doc = AgentsFile(
        agents=(Agent(id="local", name="Local", kind="ollama", role="worker", endpoints=(ep,)),),
        shapes=(),
        thresholds=(),
        rules_of_thumb=(),
    )
    monkeypatch.setattr("safo.modes.digest.load_agents_for", lambda _ctx, _args: fake_doc)
    monkeypatch.setattr(
        ollama,
        "probe",
        lambda _ep: ollama.Probe("local-box", ep.url, True, loaded=("gemma4:12b",), available=("gemma4:12b",)),
    )
    monkeypatch.setattr(
        ollama,
        "generate",
        lambda *_a, **_kw: ollama.Generation("Aggregate summary: zero anomalies.", "gemma4:12b", 10, 20, 1000000),
    )

    code, out, err = _run_safo(["digest", "--anomalies", "--prose", "--json"], env=env)
    assert code == 0, err
    doc = json.loads(out)
    assert doc["prose_state"] == "ready"
    assert doc["prose"] == "Aggregate summary: zero anomalies."
