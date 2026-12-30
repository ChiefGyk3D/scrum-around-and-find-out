# SPDX-License-Identifier: Apache-2.0
"""Read-only ephemeral in-memory SQLite query engine over local SAFO JSONL ledgers (`safo query`, #1307).

Defense-in-depth read-only guarantees:
1. Ephemeral `:memory:` database only; no on-disk SQLite files are ever opened or created.
2. Static pre-check rejects empty, oversized, NUL/control-laden, non-SELECT/WITH, or WITH RECURSIVE SQL.
3. After parameterized population, `PRAGMA query_only = ON` and `enable_load_extension(False)` lock the handle.
4. C-level SQLite limits cap attached DBs (0), triggers (0), worker threads (0), expression depth, LIKE length,
   compound selects, columns, SQL length, and string/blob result length (`SQLITE_LIMIT_LENGTH`).
5. Strict `set_authorizer` allows ONLY `SQLITE_SELECT`, `SQLITE_READ` on allowlisted ledger tables, and a closed
   allowlist of safe read-only SQL functions; `ATTACH`, `PRAGMA`, `INSERT`, `UPDATE`, `DELETE`, `DROP`, `CREATE`,
   `ALTER`, `VACUUM`, `SQLITE_RECURSIVE`, `sqlite_master`, `load_extension`, `zeroblob`, and `randomblob` are denied.
6. A progress handler enforces both wall-clock timeout and VM step count bounds.
7. Single-statement `conn.execute()` plus `fetchmany(limit + 1)` strictly caps returned rows.
"""

from __future__ import annotations

import datetime as dt
import json
import math
import re
import sqlite3
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from safo import output
from safo.trace import (
    LedgerBundle,
    ObservabilityError,
    _clean_str,
    _safe_float,
    _safe_int,
    _safe_rules,
    format_ts,
    normalize_issue,
    parse_since,
    parse_timestamp,
)

MAX_SQL_CHARS = 4096
DEFAULT_QUERY_LIMIT = 200
MAX_QUERY_ROWS = 2000
DEFAULT_QUERY_TIMEOUT_S = 2.0
MAX_QUERY_TIMEOUT_S = 10.0
PROGRESS_INTERVAL_OPS = 1000
MAX_PROGRESS_TICKS = 500
MAX_CELL_BYTES = 65_536
MAX_POPULATED_ROWS = 200_000

ALLOWED_TABLES: frozenset[str] = frozenset(
    {
        "hooks_log",
        "hooks_rules",
        "worker_runs",
        "outcomes",
        "audit_events",
        "contextrot",
        "all_events",
    }
)

# Closed allowlist of safe read-only scalar, aggregate, date, and JSON SQLite functions.
# Deliberately excludes load_extension, zeroblob, randomblob, replace, printf, format, char, sqlite_version, etc.
ALLOWED_SQL_FUNCTIONS: frozenset[str] = frozenset(
    {
        "abs",
        "avg",
        "coalesce",
        "count",
        "date",
        "datetime",
        "glob",
        "group_concat",
        "ifnull",
        "iif",
        "instr",
        "json_array_length",
        "json_extract",
        "json_type",
        "julianday",
        "length",
        "like",
        "lower",
        "ltrim",
        "max",
        "min",
        "nullif",
        "round",
        "rtrim",
        "strftime",
        "substr",
        "substring",
        "sum",
        "time",
        "total",
        "trim",
        "typeof",
        "unixepoch",
        "upper",
    }
)

TABLE_SCHEMAS: Mapping[str, tuple[tuple[str, str], ...]] = {
    "hooks_log": (
        ("line_no", "INTEGER"),
        ("ts", "TEXT"),
        ("decision", "TEXT"),
        ("mode", "TEXT"),
        ("model", "TEXT"),
        ("local_reachable", "INTEGER"),
        ("local_step", "INTEGER"),
        ("na", "INTEGER"),
        ("rules_json", "TEXT"),
        ("health", "TEXT"),
        ("diagnostic", "TEXT"),
        ("check_ms", "INTEGER"),
        ("task_class", "TEXT"),
        ("pace_mode", "TEXT"),
        ("route", "TEXT"),
        ("override", "INTEGER"),
        ("client", "TEXT"),
        ("repo", "TEXT"),
        ("issue", "TEXT"),
        ("session_id", "TEXT"),
    ),
    "hooks_rules": (
        ("line_no", "INTEGER"),
        ("ts", "TEXT"),
        ("decision", "TEXT"),
        ("model", "TEXT"),
        ("rule", "TEXT"),
        ("client", "TEXT"),
        ("repo", "TEXT"),
    ),
    "worker_runs": (
        ("source", "TEXT"),
        ("line_no", "INTEGER"),
        ("run_id", "TEXT"),
        ("parent_run_id", "TEXT"),
        ("task_id", "TEXT"),
        ("issue", "TEXT"),
        ("session_id", "TEXT"),
        ("status", "TEXT"),
        ("ts", "TEXT"),
        ("task_class", "TEXT"),
        ("model", "TEXT"),
        ("client", "TEXT"),
        ("provider", "TEXT"),
        ("role", "TEXT"),
        ("exit_code", "INTEGER"),
        ("seconds", "REAL"),
        ("prompt_bytes", "INTEGER"),
        ("attempt", "INTEGER"),
    ),
    "outcomes": (
        ("line_no", "INTEGER"),
        ("date", "TEXT"),
        ("card", "TEXT"),
        ("issue", "TEXT"),
        ("agent", "TEXT"),
        ("shape", "TEXT"),
        ("review_rounds", "INTEGER"),
        ("rework_rounds", "INTEGER"),
        ("findings_total", "INTEGER"),
        ("findings_critical", "INTEGER"),
        ("findings_important", "INTEGER"),
        ("findings_minor", "INTEGER"),
        ("tokens", "INTEGER"),
        ("requests", "INTEGER"),
        ("model", "TEXT"),
        ("credits_used", "INTEGER"),
        ("outcome", "TEXT"),
        ("attempts", "INTEGER"),
        ("intervention_minutes", "INTEGER"),
        ("defects_after_approval", "INTEGER"),
    ),
    "audit_events": (
        ("source", "TEXT"),
        ("line_no", "INTEGER"),
        ("seq", "INTEGER"),
        ("ts", "TEXT"),
        ("event", "TEXT"),
        ("actor", "TEXT"),
        ("detail_json", "TEXT"),
    ),
    "contextrot": (
        ("session_id", "TEXT"),
        ("start_ts", "INTEGER"),
        ("compactions", "INTEGER"),
        ("turns", "INTEGER"),
        ("total_turns", "INTEGER"),
        ("degraded", "INTEGER"),
    ),
    "all_events": (
        ("source", "TEXT"),
        ("ts", "TEXT"),
        ("kind", "TEXT"),
        ("session_id", "TEXT"),
        ("run_id", "TEXT"),
        ("parent_run_id", "TEXT"),
        ("issue", "TEXT"),
        ("client", "TEXT"),
        ("model", "TEXT"),
        ("decision", "TEXT"),
        ("status", "TEXT"),
        ("rule", "TEXT"),
        ("exit_code", "INTEGER"),
        ("seconds", "REAL"),
        ("tokens", "INTEGER"),
    ),
}

_BAD_SQL_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_LEADING_SELECT_RE = re.compile(r"^\s*(?:SELECT|WITH)\b", re.IGNORECASE)
_RECURSIVE_CTE_RE = re.compile(r"^\s*WITH\s+RECURSIVE\b", re.IGNORECASE)


class QueryRefusedError(ObservabilityError):
    """A SQL query was rejected by static validation, SQLite authorizer, or resource bounds."""


@dataclass(frozen=True)
class QueryResult:
    columns: tuple[str, ...]
    rows: tuple[tuple[Any, ...], ...]
    truncated: bool
    row_count: int
    limit: int
    elapsed_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "columns": list(self.columns),
            "rows": [dict(zip(self.columns, row, strict=True)) for row in self.rows],
            "row_count": self.row_count,
            "limit": self.limit,
            "truncated": self.truncated,
            "elapsed_ms": self.elapsed_ms,
        }


def validate_sql_text(sql: str) -> str:
    """Static pre-check before SQLite preparation: single read-only SELECT/WITH, bounded length, no NUL/controls."""
    if not isinstance(sql, str):
        raise QueryRefusedError("SQL query must be a string")
    if len(sql) > MAX_SQL_CHARS:
        raise QueryRefusedError(f"SQL query exceeds maximum length of {MAX_SQL_CHARS} characters")
    if _BAD_SQL_CTRL.search(sql):
        raise QueryRefusedError("SQL query contains forbidden control or NUL characters")
    stripped = sql.strip()
    if not stripped:
        raise QueryRefusedError("SQL query is empty")
    if not _LEADING_SELECT_RE.match(stripped):
        raise QueryRefusedError("only read-only SELECT or non-recursive WITH queries are allowed")
    if _RECURSIVE_CTE_RE.match(stripped):
        raise QueryRefusedError("recursive CTEs (WITH RECURSIVE) are not allowed")
    return stripped


def _create_tables(conn: sqlite3.Connection) -> None:
    conn.execute(
        "CREATE TABLE hooks_log ("
        "line_no INTEGER, ts TEXT, decision TEXT, mode TEXT, model TEXT, "
        "local_reachable INTEGER, local_step INTEGER, na INTEGER, rules_json TEXT, "
        "health TEXT, diagnostic TEXT, check_ms INTEGER, task_class TEXT, pace_mode TEXT, "
        "route TEXT, override INTEGER, client TEXT, repo TEXT, issue TEXT, session_id TEXT)"
    )
    conn.execute(
        "CREATE TABLE hooks_rules ("
        "line_no INTEGER, ts TEXT, decision TEXT, model TEXT, rule TEXT, client TEXT, repo TEXT)"
    )
    conn.execute(
        "CREATE TABLE worker_runs ("
        "source TEXT, line_no INTEGER, run_id TEXT, parent_run_id TEXT, task_id TEXT, "
        "issue TEXT, session_id TEXT, status TEXT, ts TEXT, task_class TEXT, model TEXT, "
        "client TEXT, provider TEXT, role TEXT, exit_code INTEGER, seconds REAL, "
        "prompt_bytes INTEGER, attempt INTEGER)"
    )
    conn.execute(
        "CREATE TABLE outcomes ("
        "line_no INTEGER, date TEXT, card TEXT, issue TEXT, agent TEXT, shape TEXT, "
        "review_rounds INTEGER, rework_rounds INTEGER, findings_total INTEGER, "
        "findings_critical INTEGER, findings_important INTEGER, findings_minor INTEGER, "
        "tokens INTEGER, requests INTEGER, model TEXT, credits_used INTEGER, outcome TEXT, "
        "attempts INTEGER, intervention_minutes INTEGER, defects_after_approval INTEGER)"
    )
    conn.execute(
        "CREATE TABLE audit_events ("
        "source TEXT, line_no INTEGER, seq INTEGER, ts TEXT, event TEXT, actor TEXT, detail_json TEXT)"
    )
    conn.execute(
        "CREATE TABLE contextrot ("
        "session_id TEXT, start_ts INTEGER, compactions INTEGER, turns INTEGER, total_turns INTEGER, degraded INTEGER)"
    )
    conn.execute(
        "CREATE TABLE all_events ("
        "source TEXT, ts TEXT, kind TEXT, session_id TEXT, run_id TEXT, parent_run_id TEXT, "
        "issue TEXT, client TEXT, model TEXT, decision TEXT, status TEXT, rule TEXT, "
        "exit_code INTEGER, seconds REAL, tokens INTEGER)"
    )


def _bool_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return 1 if value else 0
    return None


def _populate_tables(
    conn: sqlite3.Connection,
    bundle: LedgerBundle,
    since_dt: dt.datetime | None,
    *,
    deadline: float,
    max_rows: int = MAX_POPULATED_ROWS,
) -> None:
    inserted = 0
    scanned = 0

    def _tick_scan() -> None:
        nonlocal scanned
        scanned += 1
        if scanned & 255 == 0 and time.monotonic() > deadline:
            raise QueryRefusedError("ledger population aborted: execution time limit exceeded")

    def _insert(stmt: str, params: tuple[Any, ...]) -> None:
        nonlocal inserted
        inserted += 1
        if inserted > max_rows:
            raise QueryRefusedError(f"ledger population exceeded row limit ({max_rows})")
        if inserted & 255 == 0 and time.monotonic() > deadline:
            raise QueryRefusedError("ledger population aborted: execution time limit exceeded")
        conn.execute(stmt, params)

    # hooks_log & hooks_rules
    for row in bundle.hooks.rows:
        _tick_scan()
        ts = parse_timestamp(row.get("ts"))
        if since_dt is not None and (ts is None or ts < since_dt):
            continue
        ts_str = format_ts(ts)
        line_no = _safe_int(row.get("_line_no")) or 0
        decision = _clean_str(row.get("decision"), 32)
        model = _clean_str(row.get("model"), 64)
        client = _clean_str(row.get("client"), 64)
        repo = _clean_str(row.get("repo"), 128)
        issue = normalize_issue(row.get("issue")) or normalize_issue(row.get("brief"))
        session_id = _clean_str(row.get("session_id"), 128)
        rules = _safe_rules(row.get("rules"))
        rules_json = json.dumps(list(rules), separators=(",", ":"), ensure_ascii=True)
        check_ms = _safe_int(row.get("check_ms"))
        _insert(
            "INSERT INTO hooks_log VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                line_no,
                ts_str,
                decision,
                _clean_str(row.get("mode"), 16),
                model,
                _bool_int(row.get("local_reachable")),
                _bool_int(row.get("local_step")),
                _bool_int(row.get("na")),
                rules_json,
                _clean_str(row.get("health"), 32),
                _clean_str(row.get("diagnostic"), 64),
                check_ms,
                _clean_str(row.get("class"), 64),
                _clean_str(row.get("pace_mode"), 32),
                _clean_str(row.get("route"), 16),
                _bool_int(row.get("override")),
                client,
                repo,
                issue,
                session_id,
            ),
        )
        for rname in rules:
            _insert(
                "INSERT INTO hooks_rules VALUES (?, ?, ?, ?, ?, ?, ?)",
                (line_no, ts_str, decision, model, rname, client, repo),
            )
        _insert(
            "INSERT INTO all_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "hooks",
                ts_str,
                "guard",
                session_id,
                _clean_str(row.get("run_id") or row.get("run"), 64),
                _clean_str(row.get("parent_run_id"), 64),
                issue,
                client,
                model,
                decision,
                _clean_str(row.get("health"), 32),
                rules[0] if rules else "",
                None,
                round(check_ms / 1000.0, 3) if check_ms is not None and check_ms >= 0 else None,
                None,
            ),
        )

    # worker_runs
    for ledger, default_client in (
        (bundle.codex_runs, "codex"),
        (bundle.agy_runs, "antigravity-cli"),
        (bundle.claude_runs, "claude"),
    ):
        for row in ledger.rows:
            _tick_scan()
            ts = parse_timestamp(row.get("ts"))
            if since_dt is not None and (ts is None or ts < since_dt):
                continue
            ts_str = format_ts(ts)
            run_id = _clean_str(row.get("run") or row.get("run_id"), 64)
            parent_run_id = _clean_str(row.get("parent_run_id"), 64)
            task_id = _clean_str(row.get("task_id"), 128)
            issue = normalize_issue(row.get("issue")) or normalize_issue(task_id)
            session_id = _clean_str(row.get("session_id"), 128)
            status = _clean_str(row.get("status"), 32)
            client = _clean_str(row.get("client"), 64) or default_client
            model = _clean_str(row.get("model"), 128)
            exit_code = _safe_int(row.get("exit"))
            seconds = _safe_float(row.get("seconds"))
            tokens = _safe_int(row.get("tokens"))
            _insert(
                "INSERT INTO worker_runs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    ledger.source,
                    _safe_int(row.get("_line_no")) or 0,
                    run_id,
                    parent_run_id,
                    task_id,
                    issue,
                    session_id,
                    status,
                    ts_str,
                    _clean_str(row.get("class"), 64),
                    model,
                    client,
                    _clean_str(row.get("provider"), 64),
                    _clean_str(row.get("role"), 64),
                    exit_code,
                    seconds,
                    _safe_int(row.get("prompt_bytes")),
                    _safe_int(row.get("attempt")),
                ),
            )
            _insert(
                "INSERT INTO all_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    ledger.source,
                    ts_str,
                    "run",
                    session_id,
                    run_id,
                    parent_run_id,
                    issue,
                    client,
                    model,
                    "",
                    status,
                    "",
                    exit_code,
                    seconds,
                    tokens,
                ),
            )

    # outcomes
    for row in bundle.outcomes.rows:
        _tick_scan()
        ts = parse_timestamp(row.get("date"))
        if since_dt is not None and (ts is None or ts < since_dt):
            continue
        ts_str = format_ts(ts)
        card = _clean_str(row.get("card"), 256)
        issue = normalize_issue(card) or normalize_issue(row.get("issue"))
        raw_findings = row.get("findings")
        findings: Mapping[str, Any] = raw_findings if isinstance(raw_findings, Mapping) else {}
        f_crit = _safe_int(findings.get("critical")) or 0
        f_imp = _safe_int(findings.get("important")) or 0
        f_min = _safe_int(findings.get("minor")) or 0
        f_unr = _safe_int(findings.get("unrated")) or 0
        f_tot = f_crit + f_imp + f_min + f_unr
        agent = _clean_str(row.get("agent"), 64)
        model = _clean_str(row.get("model"), 128)
        outcome_val = _clean_str(row.get("outcome"), 32) or "accepted"
        tokens = _safe_int(row.get("tokens"))
        _insert(
            "INSERT INTO outcomes VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                _safe_int(row.get("_line_no")) or 0,
                _clean_str(row.get("date"), 16),
                card,
                issue,
                agent,
                _clean_str(row.get("shape"), 64),
                _safe_int(row.get("review_rounds")),
                _safe_int(row.get("rework_rounds")),
                f_tot,
                f_crit,
                f_imp,
                f_min,
                tokens,
                _safe_int(row.get("requests")),
                model,
                _safe_int(row.get("credits_used")),
                outcome_val,
                _safe_int(row.get("attempts")),
                _safe_int(row.get("intervention_minutes")),
                _safe_int(row.get("defects_after_approval")),
            ),
        )
        _insert(
            "INSERT INTO all_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "outcomes",
                ts_str,
                "outcome",
                "",
                "",
                "",
                issue,
                agent,
                model,
                "",
                outcome_val,
                "",
                None,
                None,
                tokens,
            ),
        )

    # audit_events (egress)
    for row in bundle.egress.rows:
        _tick_scan()
        ts = parse_timestamp(row.get("ts"))
        if since_dt is not None and (ts is None or ts < since_dt):
            continue
        ts_str = format_ts(ts)
        raw_detail = row.get("detail")
        detail: Mapping[str, Any] = raw_detail if isinstance(raw_detail, Mapping) else {}
        detail_json = json.dumps(detail, sort_keys=True, separators=(",", ":"), ensure_ascii=True)[:4096]
        event = _clean_str(row.get("event"), 64)
        actor = _clean_str(row.get("actor"), 64)
        _insert(
            "INSERT INTO audit_events VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                "egress",
                _safe_int(row.get("_line_no")) or 0,
                _safe_int(row.get("seq")),
                ts_str,
                event,
                actor,
                detail_json,
            ),
        )
        _insert(
            "INSERT INTO all_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "egress",
                ts_str,
                "egress",
                "",
                _clean_str(detail.get("run_id"), 64),
                "",
                "",
                actor,
                "",
                "deny" if "deny" in event else "allow",
                event,
                "",
                None,
                None,
                None,
            ),
        )

    # contextrot
    for row in bundle.contextrot.rows:
        _tick_scan()
        start_ts = _safe_int(row.get("start_ts"))
        ts = parse_timestamp(start_ts)
        if since_dt is not None and (ts is None or ts < since_dt):
            continue
        _insert(
            "INSERT INTO contextrot VALUES (?, ?, ?, ?, ?, ?)",
            (
                _clean_str(row.get("session_id"), 128),
                start_ts,
                _safe_int(row.get("compactions")),
                _safe_int(row.get("turns")),
                _safe_int(row.get("total_turns")),
                _bool_int(row.get("degraded")),
            ),
        )

    conn.commit()


def _readonly_authorizer(
    action: int,
    arg1: str | None,
    arg2: str | None,
    dbname: str | None,
    source: str | None,
) -> int:
    """Strict allowlist SQLite authorizer: SELECT + allowlisted table reads + allowlisted read-only functions only."""
    del source
    if action == sqlite3.SQLITE_SELECT:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_READ:
        if dbname not in (None, "", "main"):
            return sqlite3.SQLITE_DENY
        if arg1 in (None, "") or arg1 in ALLOWED_TABLES:
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_FUNCTION:
        if isinstance(arg2, str) and arg2.lower() in ALLOWED_SQL_FUNCTIONS:
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_DENY


def _apply_engine_limits(conn: sqlite3.Connection) -> None:
    limits = (
        ("SQLITE_LIMIT_ATTACHED", 0),
        ("SQLITE_LIMIT_COLUMN", 64),
        ("SQLITE_LIMIT_COMPOUND_SELECT", 8),
        ("SQLITE_LIMIT_EXPR_DEPTH", 32),
        ("SQLITE_LIMIT_FUNCTION_ARG", 16),
        ("SQLITE_LIMIT_LENGTH", MAX_CELL_BYTES),
        ("SQLITE_LIMIT_LIKE_PATTERN_LENGTH", 128),
        ("SQLITE_LIMIT_SQL_LENGTH", MAX_SQL_CHARS),
        ("SQLITE_LIMIT_TRIGGER_DEPTH", 0),
        ("SQLITE_LIMIT_VARIABLE_NUMBER", 64),
        ("SQLITE_LIMIT_WORKER_THREADS", 0),
    )
    for attr, cap in limits:
        code = getattr(sqlite3, attr, None)
        if isinstance(code, int):
            conn.setlimit(code, cap)


def _sanitize_cell(value: Any) -> Any:
    if value is None or isinstance(value, (int, bool)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, bytes):
        return value[:MAX_CELL_BYTES].decode("utf-8", errors="replace")
    return str(value)[:MAX_CELL_BYTES]


def _disambiguate_columns(raw_cols: Sequence[str]) -> tuple[str, ...]:
    """Ensure duplicate SQL column aliases never collapse silently in dict serialization."""
    used: set[str] = set()
    out: list[str] = []
    for raw in raw_cols:
        name = raw or "col"
        if name not in used:
            used.add(name)
            out.append(name)
            continue
        suffix = 2
        while f"{name}_{suffix}" in used:
            suffix += 1
        chosen = f"{name}_{suffix}"
        used.add(chosen)
        out.append(chosen)
    return tuple(out)


def execute_query(
    bundle: LedgerBundle,
    sql: str,
    *,
    now: dt.datetime,
    since: str = "",
    limit: int = DEFAULT_QUERY_LIMIT,
    timeout_s: float = DEFAULT_QUERY_TIMEOUT_S,
    max_populated_rows: int = MAX_POPULATED_ROWS,
) -> QueryResult:
    """Execute one strictly read-only SQLite SELECT query over local JSONL ledgers in an ephemeral :memory: DB."""
    validated = validate_sql_text(sql)
    if not 1 <= limit <= MAX_QUERY_ROWS:
        raise QueryRefusedError(f"--limit must be between 1 and {MAX_QUERY_ROWS}")
    if not 0.05 <= timeout_s <= MAX_QUERY_TIMEOUT_S:
        raise QueryRefusedError(f"--timeout must be between 0.05 and {MAX_QUERY_TIMEOUT_S} seconds")
    since_dt = parse_since(since, now) if since else None

    started = time.monotonic()
    deadline = started + timeout_s

    conn = sqlite3.connect(":memory:", isolation_level=None)
    try:
        if hasattr(conn, "enable_load_extension"):
            conn.enable_load_extension(False)
        _apply_engine_limits(conn)
        conn.execute("BEGIN")
        _create_tables(conn)
        _populate_tables(conn, bundle, since_dt, deadline=deadline, max_rows=max_populated_rows)

        # Lock down completely before preparing or running ANY user SQL.
        conn.execute("PRAGMA query_only = ON")
        conn.set_authorizer(_readonly_authorizer)

        ticks = [0]

        def _progress() -> int:
            ticks[0] += 1
            if ticks[0] > MAX_PROGRESS_TICKS or time.monotonic() > deadline:
                return 1
            return 0

        conn.set_progress_handler(_progress, PROGRESS_INTERVAL_OPS)
        try:
            cursor = conn.execute(validated)
            if cursor.description is None:
                raise QueryRefusedError("query returned no result columns")
            columns = _disambiguate_columns([str(col[0]) for col in cursor.description])
            fetched = cursor.fetchmany(limit + 1)
        except sqlite3.OperationalError as exc:
            msg = str(exc)
            if "interrupted" in msg.lower():
                raise QueryRefusedError("query aborted: execution time or operation limit exceeded") from None
            if "not authorized" in msg.lower():
                raise QueryRefusedError(f"query refused by read-only authorizer: {msg}") from None
            raise QueryRefusedError(f"SQL error: {msg}") from None
        except sqlite3.DatabaseError as exc:
            raise QueryRefusedError(f"query refused: {exc}") from None
        except sqlite3.ProgrammingError as exc:
            raise QueryRefusedError(f"query refused (single SELECT statement only): {exc}") from None

        truncated = len(fetched) > limit
        rows = tuple(tuple(_sanitize_cell(cell) for cell in row) for row in fetched[:limit])
        elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
        return QueryResult(
            columns=columns,
            rows=rows,
            truncated=truncated,
            row_count=len(rows),
            limit=limit,
            elapsed_ms=elapsed_ms,
        )
    finally:
        conn.close()


def describe_tables() -> list[dict[str, Any]]:
    return [
        {
            "table": name,
            "columns": [{"name": col, "type": col_type} for col, col_type in cols],
        }
        for name, cols in TABLE_SCHEMAS.items()
    ]


def render_query_text(result: QueryResult) -> list[str]:
    if not result.columns:
        return ["(no columns)"]
    safe_cols = [output.line(c) for c in result.columns]
    header = " | ".join(safe_cols)
    sep = "-+-".join("-" * max(3, len(c)) for c in safe_cols)
    lines = [header, sep]
    for row in result.rows:
        lines.append(" | ".join("NULL" if v is None else output.line(str(v)) for v in row))
    suffix = " (truncated at limit)" if result.truncated else ""
    lines.append(f"({result.row_count} rows, {result.elapsed_ms} ms){suffix}")
    return lines
