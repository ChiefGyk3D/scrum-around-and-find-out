# SPDX-License-Identifier: Apache-2.0
"""Tests for read-only ephemeral SQLite `safo query` engine and hostile SQL injection defenses (#1307)."""

from __future__ import annotations

import datetime as dt
import io
import json
import os
from pathlib import Path
from typing import Any

import pytest

from safo import cli, ledger_query, trace

NOW = dt.datetime(2026, 12, 29, 18, 0, 0, tzinfo=dt.UTC)


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    path.chmod(0o600)


def _seed_state(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    state = home / ".local" / "state"
    safo_state = state / "safo"
    _write_jsonl(
        safo_state / "hooks" / "log.jsonl",
        [
            {
                "ts": "2026-12-29T16:00:00",
                "decision": "deny",
                "mode": "block",
                "model": "sonnet",
                "local_reachable": True,
                "local_step": False,
                "na": False,
                "rules": ["no-local-step", "no-issue"],
                "health": "healthy",
                "diagnostic": "",
                "client": "antigravity",
                "repo": "ChiefGyk3D/scrum-around-and-find-out",
                "issue": "ChiefGyk3D/scrum-around-and-find-out#1307",
            },
            {
                "ts": "2026-12-29T17:00:00",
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
                "issue": "ChiefGyk3D/scrum-around-and-find-out#1307",
            },
        ],
    )
    _write_jsonl(
        safo_state / "codex-runs.jsonl",
        [
            {
                "run": "r1",
                "status": "finished",
                "ts": "2026-12-29T16:30:00Z",
                "class": "security",
                "model": "gpt-6-sol",
                "exit": 0,
                "seconds": 32.5,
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
                "agent": "codex",
                "shape": "code",
                "review_rounds": 1,
                "tokens": 4200,
                "outcome": "accepted",
            }
        ],
    )
    env = {"HOME": str(home), "XDG_STATE_HOME": str(state), "XDG_CONFIG_HOME": str(home / ".config")}
    return safo_state, env


def _run(argv: list[str], *, env: dict[str, str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(argv, env=env, out=out, err=err, now=NOW)
    return code, out.getvalue(), err.getvalue()


def test_query_tables_and_valid_select_with_json(tmp_path: Path) -> None:
    _, env = _seed_state(tmp_path)

    code_t, out_t, err_t = _run(["query", "--tables", "--json"], env=env)
    assert code_t == 0, err_t
    tables_doc = json.loads(out_t)
    assert tables_doc["schema_version"] == 1
    assert tables_doc["command"] == "safo query"
    names = {t["table"] for t in tables_doc["tables"]}
    assert names == ledger_query.ALLOWED_TABLES

    code, out, err = _run(
        [
            "query",
            "SELECT rule, COUNT(*) AS hits FROM hooks_rules GROUP BY rule ORDER BY rule",
            "--json",
        ],
        env=env,
    )
    assert code == 0, err
    doc = json.loads(out)
    assert doc["ok"] is True
    assert doc["row_count"] == 2
    assert doc["truncated"] is False
    assert doc["rows"] == [
        {"hits": 1, "rule": "no-issue"},
        {"hits": 1, "rule": "no-local-step"},
    ]

    # Non-recursive WITH CTE + json_extract + JOIN work
    code2, out2, err2 = _run(
        [
            "query",
            "WITH d AS (SELECT issue, json_extract(rules_json, '$[0]') AS first_rule "
            "FROM hooks_log WHERE decision='deny') "
            "SELECT d.first_rule, w.model FROM d JOIN worker_runs w ON w.issue = d.issue",
            "--json",
        ],
        env=env,
    )
    assert code2 == 0, err2
    doc2 = json.loads(out2)
    assert doc2["rows"] == [{"first_rule": "no-local-step", "model": "gpt-6-sol"}]


def test_query_respects_row_limit_and_double_colon_json_safety(tmp_path: Path) -> None:
    safo_state, env = _seed_state(tmp_path)
    _write_jsonl(
        safo_state / "hooks" / "log.jsonl",
        [
            {
                "ts": f"2026-12-29T16:{i:02d}:00",
                "decision": "warn",
                "mode": "warn",
                "model": "sonnet",
                "local_reachable": True,
                "local_step": False,
                "na": False,
                "rules": [],
                "health": "healthy",
                "diagnostic": "",
                "client": "::error::forged",
            }
            for i in range(10)
        ],
    )
    code, out, err = _run(["query", "SELECT client FROM hooks_log", "--limit", "3", "--json"], env=env)
    assert code == 0, err
    assert "::" not in out
    doc = json.loads(out)
    assert doc["row_count"] == 3
    assert doc["truncated"] is True
    assert doc["rows"][0]["client"] == "::error::forged"


@pytest.mark.parametrize(
    "hostile_sql",
    [
        "INSERT INTO hooks_log (decision) VALUES ('allow')",
        "UPDATE hooks_log SET decision = 'allow'",
        "DELETE FROM hooks_log",
        "DROP TABLE hooks_log",
        "CREATE TABLE pwn (x INT)",
        "ALTER TABLE hooks_log ADD COLUMN pwn TEXT",
        "ATTACH DATABASE ':memory:' AS evil",
        "ATTACH DATABASE '/tmp/pwn.sqlite' AS evil",
        "DETACH DATABASE main",
        "PRAGMA query_only = OFF",
        "PRAGMA table_info(hooks_log)",
        "SELECT * FROM pragma_table_info('hooks_log')",
        "SELECT * FROM pragma_database_list",
        "SELECT readfile('/etc/passwd')",
        "SELECT writefile('/tmp/pwn', 'x')",
        "VACUUM",
        "REINDEX",
        "SELECT 1; DROP TABLE hooks_log",
        "SELECT * FROM hooks_log; ATTACH DATABASE ':memory:' AS evil",
        "WITH RECURSIVE bomb(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM bomb) SELECT * FROM bomb",
        "SELECT load_extension('/tmp/evil.so')",
        "SELECT zeroblob(100000000)",
        "SELECT randomblob(100000000)",
        "SELECT * FROM sqlite_master",
        "SELECT * FROM sqlite_schema",
        "SELECT sqlite_version()",
        "SELECT printf('%999999s', 'x')",
        "SELECT value FROM hooks_log, json_each(hooks_log.rules_json)",
        "SELECT 'a'\x00",
        "   ",
        "SELECT " + ("1+" * 2500) + "1",
    ],
)
def test_hostile_sql_injection_and_abuse_refused(tmp_path: Path, hostile_sql: str) -> None:
    safo_state, env = _seed_state(tmp_path)
    bundle = trace.load_ledgers(safo_state)
    with pytest.raises(ledger_query.QueryRefusedError):
        ledger_query.execute_query(bundle, hostile_sql, now=NOW)

    # Also prove CLI exits 2 and never leaks raw stack traces
    code, out, err = _run(["query", hostile_sql], env=env)
    assert code == 2
    assert out == ""
    assert "error:" in err


def test_query_aborts_expensive_cartesian_join_via_progress_handler(tmp_path: Path) -> None:
    safo_state, _ = _seed_state(tmp_path)
    _write_jsonl(
        safo_state / "hooks" / "log.jsonl",
        [
            {
                "ts": "2026-12-29T16:00:00",
                "decision": "allow",
                "mode": "warn",
                "model": "sonnet",
                "local_reachable": True,
                "local_step": True,
                "na": False,
                "rules": [],
                "health": "healthy",
                "diagnostic": "",
            }
            for _ in range(80)
        ],
    )
    bundle = trace.load_ledgers(safo_state)
    # 80^4 = 40.96M row cross-join triggers the progress handler VM op cap cleanly
    sql = "SELECT COUNT(*) FROM hooks_log a, hooks_log b, hooks_log c, hooks_log d"
    with pytest.raises(ledger_query.QueryRefusedError, match="aborted"):
        ledger_query.execute_query(bundle, sql, now=NOW, timeout_s=0.5)


def test_query_refuses_symlink_and_fifo_ledgers(tmp_path: Path) -> None:
    safo_state, env = _seed_state(tmp_path)
    os.unlink(safo_state / "codex-runs.jsonl")
    os.mkfifo(safo_state / "codex-runs.jsonl", 0o600)
    code, _, err = _run(["query", "SELECT COUNT(*) FROM hooks_log"], env=env)
    assert code == 2
    assert "non-regular" in err.lower() or "fifo" in err.lower()


def test_query_population_row_cap_fails_closed(tmp_path: Path) -> None:
    safo_state, _ = _seed_state(tmp_path)
    bundle = trace.load_ledgers(safo_state)
    with pytest.raises(ledger_query.QueryRefusedError, match="row limit"):
        ledger_query.execute_query(bundle, "SELECT COUNT(*) FROM hooks_log", now=NOW, max_populated_rows=2)


def test_query_render_text_escapes_aliases_and_cells_and_disambiguates_duplicates(tmp_path: Path) -> None:
    safo_state, _ = _seed_state(tmp_path)
    bundle = trace.load_ledgers(safo_state)
    # Finding 3: hostile column alias and cell value with newline + :: workflow command
    res = ledger_query.execute_query(
        bundle,
        'SELECT decision AS "a::error::b", \'x::warning::y\' AS "c" FROM hooks_log LIMIT 1',
        now=NOW,
    )
    rendered = "\n".join(ledger_query.render_query_text(res))
    assert "::" not in rendered
    assert "error" in rendered and "warning" in rendered

    # Finding 4: duplicate SQL column aliases are preserved deterministically without silent drop
    dup = ledger_query.execute_query(
        bundle,
        "SELECT decision AS x, model AS x, mode AS x FROM hooks_log ORDER BY line_no LIMIT 1",
        now=NOW,
    )
    assert dup.columns == ("x", "x_2", "x_3")
    row_dict = dup.to_dict()["rows"][0]
    assert row_dict == {"x": "deny", "x_2": "sonnet", "x_3": "block"}


def test_query_contextrot_since_filters_stale_and_missing_start_ts(tmp_path: Path) -> None:
    safo_state, env = _seed_state(tmp_path)
    ctx_dir = safo_state / "hooks" / "contextrot"
    ctx_dir.mkdir(parents=True, mode=0o700)
    # Fresh session (within 24h of NOW=2026-12-29T18:00:00Z -> epoch 1798567200)
    (ctx_dir / "fresh.json").write_text(
        json.dumps({"session_id": "fresh", "start_ts": 1798560000, "compactions": 1, "turns": 10}),
        encoding="utf-8",
    )
    (ctx_dir / "fresh.json").chmod(0o600)
    # Stale session (months old)
    (ctx_dir / "stale.json").write_text(
        json.dumps({"session_id": "stale", "start_ts": 1700000000, "compactions": 5, "turns": 200}),
        encoding="utf-8",
    )
    (ctx_dir / "stale.json").chmod(0o600)
    # Missing start_ts
    (ctx_dir / "notime.json").write_text(
        json.dumps({"session_id": "notime", "compactions": 4, "turns": 150}),
        encoding="utf-8",
    )
    (ctx_dir / "notime.json").chmod(0o600)

    code, out, err = _run(
        ["query", "SELECT session_id FROM contextrot ORDER BY session_id", "--since", "24h", "--json"],
        env=env,
    )
    assert code == 0, err
    doc = json.loads(out)
    assert doc["rows"] == [{"session_id": "fresh"}]


def test_query_normalizes_nonfinite_float_for_json_and_checks_scan_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    safo_state, env = _seed_state(tmp_path)
    # Non-finite SQLite overflow (1e999 -> inf) normalizes to null so --json never raises ValueError
    code, out, err = _run(["query", "SELECT 1e999 AS big, -1e999 AS small", "--json"], env=env)
    assert code == 0, err
    doc = json.loads(out)
    assert doc["rows"] == [{"big": None, "small": None}]

    # Scan deadline check fires even when --since filters out all rows before _insert
    _write_jsonl(
        safo_state / "hooks" / "log.jsonl",
        [{"ts": "2020-01-01T00:00:00", "decision": "allow", "rules": []} for _ in range(300)],
    )
    bundle = trace.load_ledgers(safo_state)
    ticks = iter([100.0, 200.0, 200.0])
    monkeypatch.setattr("safo.ledger_query.time.monotonic", lambda: next(ticks, 200.0))
    with pytest.raises(ledger_query.QueryRefusedError, match="time limit"):
        ledger_query.execute_query(bundle, "SELECT COUNT(*) FROM hooks_log", now=NOW, since="24h", timeout_s=0.1)
