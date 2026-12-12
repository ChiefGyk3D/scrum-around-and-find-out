# SPDX-License-Identifier: Apache-2.0
"""Denial circuit breaker (#1022): trips on a run or a dense window of denials, resets on a human message, and fails
safe on corrupt state while failing open on environmental errors. Report-only by default."""

from __future__ import annotations

import json
import os
import stat
import time
from pathlib import Path

import pytest

from safo import denialbreaker as db
from safo.denialbreaker import Config

SESSION = "session-one"


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    return tmp_path / "circuit"


def feed(folder: Path, decisions: list[str], cfg: Config, session: str = SESSION) -> None:
    for d in decisions:
        db.record(folder, session, d, cfg, now=1000.0)


ENFORCE = Config(mode="enforce")


def test_defaults_are_report_only_three_and_ten_of_fifty() -> None:
    cfg = db.parse_config({})
    assert (cfg.mode, cfg.streak, cfg.window, cfg.window_denials) == ("report", 3, 50, 10)


def test_three_consecutive_denials_trip(folder: Path) -> None:
    feed(folder, ["deny", "deny"], ENFORCE)
    assert not db.check(folder, SESSION, ENFORCE, now=1000.0).tripped
    feed(folder, ["deny"], ENFORCE)
    verdict = db.check(folder, SESSION, ENFORCE, now=1000.0)
    assert verdict.tripped and verdict.refuse and "report" in verdict.message.lower()


def test_an_allow_ends_the_streak(folder: Path) -> None:
    feed(folder, ["deny", "deny", "allow", "deny", "deny"], ENFORCE)
    assert not db.check(folder, SESSION, ENFORCE, now=1000.0).tripped


def test_warn_ends_the_streak_and_error_is_neutral(folder: Path) -> None:
    feed(folder, ["deny", "deny", "warn", "deny", "deny"], ENFORCE)
    assert not db.check(folder, SESSION, ENFORCE, now=1000.0).tripped
    feed(folder, ["error", "deny"], ENFORCE)  # error neither counts nor resets: this is the third in a row
    assert db.check(folder, SESSION, ENFORCE, now=1000.0).tripped


def test_ten_denials_in_fifty_trip_with_allows_between(folder: Path) -> None:
    pattern = ["deny", "deny", "allow"] * 4 + ["deny", "deny"]  # 10 denials, never 3 in a row
    feed(folder, pattern, ENFORCE)
    assert db.check(folder, SESSION, ENFORCE, now=1000.0).tripped


def test_nine_in_the_window_do_not_trip_and_old_denials_fall_out(folder: Path) -> None:
    feed(folder, (["deny", "deny", "allow"] * 4 + ["deny"]), ENFORCE)  # 9 denials
    assert not db.check(folder, SESSION, ENFORCE, now=1000.0).tripped
    feed(folder, ["allow"] * 60, ENFORCE)
    feed(folder, ["deny", "deny", "allow"] * 3, ENFORCE)  # the first nine fell out of the last 50
    assert not db.check(folder, SESSION, ENFORCE, now=1000.0).tripped


def test_report_mode_flags_but_never_refuses(folder: Path) -> None:
    cfg = Config(mode="report")
    feed(folder, ["deny"] * 3, cfg)
    verdict = db.check(folder, SESSION, cfg, now=1000.0)
    assert verdict.tripped and not verdict.refuse


def test_trip_is_sticky_until_a_human_message_resets(folder: Path) -> None:
    feed(folder, ["deny"] * 3, ENFORCE)
    feed(folder, ["allow"], ENFORCE)  # a stray allow does not clear it
    assert db.check(folder, SESSION, ENFORCE, now=1000.0).refuse
    db.reset(folder, SESSION)
    assert not db.check(folder, SESSION, ENFORCE, now=1000.0).tripped
    feed(folder, ["deny", "deny"], ENFORCE)
    assert not db.check(folder, SESSION, ENFORCE, now=1000.0).tripped  # the streak restarted from zero


def test_the_breakers_own_refusal_is_not_counted(folder: Path) -> None:
    feed(folder, ["deny"] * 3, ENFORCE)
    for _ in range(20):
        db.record(folder, SESSION, "deny", ENFORCE, now=1000.0, own=True)
    db.reset(folder, SESSION)
    assert not db.check(folder, SESSION, ENFORCE, now=1000.0).tripped


def test_sessions_are_independent(folder: Path) -> None:
    feed(folder, ["deny"] * 3, ENFORCE, "a")
    assert db.check(folder, "a", ENFORCE, now=1000.0).tripped
    assert not db.check(folder, "b", ENFORCE, now=1000.0).tripped


def test_state_is_private_bounded_and_holds_no_text(folder: Path) -> None:
    feed(folder, ["deny", "allow"] * 40, ENFORCE)
    files = list(folder.glob("*.json"))
    assert len(files) == 1
    assert stat.S_IMODE(files[0].stat().st_mode) == 0o600
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    assert files[0].stat().st_size <= db.MAX_STATE_BYTES
    assert SESSION not in files[0].name and SESSION not in files[0].read_text()
    assert set(json.loads(files[0].read_text())) == {"v", "outcomes", "streak", "tripped"}


@pytest.mark.parametrize(
    "content",
    [
        "{not json",
        "[]",
        json.dumps({"v": 1, "outcomes": "x", "streak": 0, "tripped": False}),
        json.dumps({"v": 1, "outcomes": [0, 7], "streak": 0, "tripped": False}),
        json.dumps({"v": 1, "outcomes": [], "streak": -1, "tripped": False}),
        json.dumps({"v": 2, "outcomes": [], "streak": 0, "tripped": False}),
        json.dumps({"v": 1, "outcomes": [], "streak": 0, "tripped": "no"}),
        "x" * (db.MAX_STATE_BYTES + 10),
    ],
)
def test_corrupt_state_trips_safe(folder: Path, content: str) -> None:
    feed(folder, ["allow"], ENFORCE)
    path = next(folder.glob("*.json"))
    path.write_text(content)
    verdict = db.check(folder, SESSION, ENFORCE, now=1000.0)
    assert verdict.tripped and verdict.refuse and verdict.diagnostic == "state-corrupt"
    db.reset(folder, SESSION)  # a human message rewrites a clean file
    assert not db.check(folder, SESSION, ENFORCE, now=1000.0).tripped


def test_symlinked_state_is_corrupt_not_followed(folder: Path, tmp_path: Path) -> None:
    feed(folder, ["allow"], ENFORCE)
    path = next(folder.glob("*.json"))
    target = tmp_path / "elsewhere.json"
    target.write_text(path.read_text())
    path.unlink()
    path.symlink_to(target)
    verdict = db.check(folder, SESSION, ENFORCE, now=1000.0)
    assert verdict.tripped and verdict.diagnostic == "state-corrupt"


def test_environmental_failure_fails_open_with_a_diagnostic(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x")
    verdict = db.check(blocker / "circuit", SESSION, ENFORCE, now=1000.0)
    assert not verdict.tripped and not verdict.refuse and verdict.diagnostic == "state-unavailable"
    assert db.record(blocker / "circuit", SESSION, "deny", ENFORCE, now=1000.0) == "state-unavailable"


def test_untrusted_directory_fails_open(folder: Path) -> None:
    feed(folder, ["deny"] * 3, ENFORCE)
    loose = stat.S_IRWXU | stat.S_IWGRP  # group-writable: another user could swap the state files
    os.chmod(folder, loose)
    verdict = db.check(folder, SESSION, ENFORCE, now=1000.0)
    assert not verdict.refuse and verdict.diagnostic == "state-unavailable"


@pytest.mark.parametrize("session", ["", " ", "a" * 300, "x\x00y", "line\nbreak"])
def test_bad_session_id_gets_no_state_and_a_diagnostic(folder: Path, session: str) -> None:
    assert db.record(folder, session, "deny", ENFORCE, now=1000.0) == "session-invalid"
    verdict = db.check(folder, session, ENFORCE, now=1000.0)
    assert not verdict.refuse and verdict.diagnostic == "session-invalid"
    assert not folder.exists() or not list(folder.glob("*.json"))


def test_old_files_are_pruned_and_count_is_bounded(folder: Path) -> None:
    for i in range(db.MAX_FILES + 25):
        db.record(folder, f"s{i}", "allow", ENFORCE, now=1000.0 + i)
    assert len(list(folder.glob("*.json"))) <= db.MAX_FILES
    for item in folder.glob("*.json"):
        os.utime(item, (0, 0))
    db.record(folder, "late", "allow", ENFORCE, now=time.time())
    assert len(list(folder.glob("*.json"))) == 1


@pytest.mark.parametrize(
    ("env", "expected"),
    [
        ({"SAFO_DENIAL_BREAKER": "enforce"}, "enforce"),
        ({"SAFO_DENIAL_BREAKER": "ENFORCE "}, "enforce"),
        ({"SAFO_DENIAL_BREAKER": "off"}, "report"),
        ({"SAFO_DENIAL_BREAKER": ""}, "report"),
    ],
)
def test_mode_parse_never_enforces_by_accident(env: dict[str, str], expected: str) -> None:
    assert db.parse_config(env).mode == expected


def test_threshold_parse_clamps_and_falls_back() -> None:
    cfg = db.parse_config(
        {
            "SAFO_DENIAL_BREAKER_STREAK": "1",
            "SAFO_DENIAL_BREAKER_WINDOW": "9999",
            "SAFO_DENIAL_BREAKER_WINDOW_DENIALS": "x",
        }
    )
    assert (cfg.streak, cfg.window, cfg.window_denials) == (2, 200, 10)
    cfg = db.parse_config({"SAFO_DENIAL_BREAKER_WINDOW": "10", "SAFO_DENIAL_BREAKER_WINDOW_DENIALS": "99"})
    assert cfg.window_denials == 10


def test_message_has_no_variable_text() -> None:
    assert "\n" not in db.TRIP_MESSAGE and "$" not in db.TRIP_MESSAGE


# Corpus: a synthetic dispatch log with known shape. replay() must find exactly the expected trip episodes, and a
# negative case (a corpus of isolated denials) must find none, so the guard is shown to bite and not to over-trip.
CORPUS_TRIPS = ["deny"] * 3 + ["allow"] * 5 + ["deny", "deny", "allow"] * 4 + ["deny", "deny"] + ["allow"] * 10
CORPUS_QUIET = (["deny"] + ["allow"] * 5) * 10


def rows(decisions: list[str]) -> list[object]:
    return [{"decision": d, "ts": f"2026-12-01T00:{i // 60:02d}:{i % 60:02d}"} for i, d in enumerate(decisions)]


def test_replay_corpus_finds_the_known_episodes() -> None:
    result = db.replay(rows(CORPUS_TRIPS), db.parse_config({}))
    assert result.streak_trips == 1
    assert result.window_trips == 1
    assert result.decisions == len(CORPUS_TRIPS)


def test_replay_negative_corpus_finds_none() -> None:
    result = db.replay(rows(CORPUS_QUIET), db.parse_config({}))
    assert result.streak_trips == 0 and result.window_trips == 0


def test_replay_ignores_rows_it_cannot_read() -> None:
    junk: list[object] = [{"decision": 5}, "x", {}, {"decision": "deny"}]
    result = db.replay(junk, db.parse_config({}))
    assert result.decisions == 1
