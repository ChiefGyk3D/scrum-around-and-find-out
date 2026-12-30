# SPDX-License-Identifier: Apache-2.0
"""Denial circuit breaker (#1022): trips on a run or a dense window of denials, resets on a human message, and fails
safe on corrupt state while failing open on environmental errors. Report-only by default."""

from __future__ import annotations

import json
import os
import stat
import time
from collections.abc import Callable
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
    db.reset(folder, SESSION)
    for _ in range(20):
        db.record(folder, SESSION, "deny", ENFORCE, now=1000.0, own=True)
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


# Daybreak round 1: a tripped state is never pruned, and a human message always clears a trip.
def age_all(folder: Path) -> None:
    for item in folder.glob("*.json"):
        os.utime(item, (0, 0))


def test_tripped_state_survives_age_pruning(folder: Path) -> None:
    feed(folder, ["deny"] * 3, ENFORCE, "tripped")
    feed(folder, ["allow"], ENFORCE, "quiet")
    age_all(folder)
    db.record(folder, "other", "allow", ENFORCE, now=time.time())
    assert db.check(folder, "tripped", ENFORCE, now=time.time()).refuse
    assert len(list(folder.glob("*.json"))) == 2  # the stale untripped one went; tripped and fresh stay


def test_tripped_state_survives_count_pruning_and_untripped_go_first(folder: Path) -> None:
    feed(folder, ["deny"] * 3, ENFORCE, "tripped")
    os.utime(next(folder.glob("*.json")), (1, 1))  # the oldest file of all
    for i in range(db.MAX_FILES + 25):
        db.record(folder, f"s{i}", "allow", ENFORCE, now=time.time())
    assert db.check(folder, "tripped", ENFORCE, now=time.time()).refuse
    assert len(list(folder.glob("*.json"))) <= db.MAX_FILES + 1


def test_corrupt_file_is_not_pruned_either(folder: Path) -> None:
    feed(folder, ["allow"], ENFORCE)
    path = next(folder.glob("*.json"))
    path.write_text("{bad")
    os.utime(path, (0, 0))
    db.record(folder, "other", "allow", ENFORCE, now=time.time())
    assert db.check(folder, SESSION, ENFORCE, now=time.time()).refuse


def state_path_of(folder: Path) -> Path:
    return next(folder.glob("*.json"))


def make_directory(path: Path) -> None:
    path.mkdir()
    (path / "inner").write_text("x")


def make_symlink(path: Path) -> None:
    path.symlink_to(path.parent / "nowhere")


def make_fifo(path: Path) -> None:
    os.mkfifo(path)


@pytest.mark.parametrize("make", [make_directory, make_symlink, make_fifo])
def test_human_message_clears_a_non_regular_state_path(folder: Path, make: Callable[[Path], None]) -> None:
    feed(folder, ["allow"], ENFORCE)
    path = state_path_of(folder)
    path.unlink()
    make(path)
    assert db.check(folder, SESSION, ENFORCE, now=time.time()).refuse
    assert db.reset(folder, SESSION) == ""
    assert not db.check(folder, SESSION, ENFORCE, now=time.time()).tripped
    assert path.is_file() and not path.is_symlink()
    assert len(list(folder.glob(".q-*"))) == 1  # set aside, not deleted recursively
    assert not (folder.parent / "nowhere").exists()


def test_quarantine_is_bounded(folder: Path) -> None:
    feed(folder, ["allow"], ENFORCE)
    path = state_path_of(folder)
    for _ in range(db.MAX_QUARANTINE + 4):
        path.unlink()
        make_fifo(path)
        assert db.reset(folder, SESSION) == ""
    assert len(list(folder.glob(".q-*"))) <= db.MAX_QUARANTINE


def test_reset_never_follows_a_symlink_to_a_directory(folder: Path, tmp_path: Path) -> None:
    feed(folder, ["allow"], ENFORCE)
    path = state_path_of(folder)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_text("x")
    path.unlink()
    path.symlink_to(outside)
    assert db.reset(folder, SESSION) == ""
    assert (outside / "keep").read_text() == "x"


def test_unwritable_folder_fails_open_so_a_trip_cannot_outlive_its_reset(folder: Path) -> None:
    feed(folder, ["deny"] * 3, ENFORCE)
    os.chmod(folder, stat.S_IRUSR | stat.S_IXUSR)
    try:
        assert db.reset(folder, SESSION) == "state-unavailable"
        verdict = db.check(folder, SESSION, ENFORCE, now=time.time())
        assert not verdict.refuse and verdict.diagnostic == "state-unavailable"
    finally:
        os.chmod(folder, stat.S_IRWXU)


# Daybreak round 2: the cap counts untripped files only, the recorded session is never pruned, tripped files have a
# hard ceiling beyond which new sessions fail open.
def test_tripped_files_do_not_count_against_the_cap(folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(db, "MAX_FILES", 3)
    monkeypatch.setattr(db, "MAX_TRIPPED", 50)
    for i in range(6):
        feed(folder, ["deny"] * 3, ENFORCE, f"t{i}")  # more tripped files than the cap
    now = time.time()
    for _ in range(2):
        db.record(folder, "new", "deny", ENFORCE, now=now)
    db.record(folder, "new", "deny", ENFORCE, now=now)
    assert db.check(folder, "new", ENFORCE, now=now).refuse  # its streak was not pruned away
    assert all(db.check(folder, f"t{i}", ENFORCE, now=now).refuse for i in range(6))


def test_the_session_being_recorded_is_not_pruned_in_the_same_call(folder: Path) -> None:
    far = time.time() + 30 * 24 * 3600  # its own fresh file looks stale at this clock
    for _ in range(3):
        db.record(folder, SESSION, "deny", ENFORCE, now=far)
    assert db.check(folder, SESSION, ENFORCE, now=far).refuse


def test_tripped_ceiling_fails_open_for_new_sessions_and_evicts_nothing(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(db, "MAX_TRIPPED", 3)
    for i in range(3):
        feed(folder, ["deny"] * 3, ENFORCE, f"t{i}")
    now = time.time()
    assert db.record(folder, "extra", "deny", ENFORCE, now=now) == "state-capacity"
    assert len(list(folder.glob("*.json"))) == 3
    assert all(db.check(folder, f"t{i}", ENFORCE, now=now).refuse for i in range(3))
    assert db.record(folder, "t0", "deny", ENFORCE, now=now) == ""  # an existing session keeps recording
    db.reset(folder, "t1")
    assert db.record(folder, "extra", "deny", ENFORCE, now=now) == ""  # room again once a trip is cleared


# Daybreak round 3: a human message for a session with no state writes nothing, so ordinary use cannot fill the disk.
def test_resets_of_new_sessions_leave_the_folder_empty(folder: Path) -> None:
    feed(folder, ["allow"], ENFORCE, "seed")  # the folder exists, so resets reach the lock and the file check
    for i in range(5000):
        assert db.reset(folder, f"new-{i}") == ""
    assert len(list(folder.glob("*.json"))) == 1 and not list(folder.glob(".q-*"))  # only the seed's own file
    assert not db.check(folder, "new-0", ENFORCE, now=time.time()).tripped


def test_reset_with_no_folder_creates_nothing(tmp_path: Path) -> None:
    missing = tmp_path / "never"
    assert db.reset(missing, SESSION) == ""
    assert not missing.exists()


def test_reset_of_an_existing_clean_file_does_not_grow_the_folder(folder: Path) -> None:
    feed(folder, ["allow"], ENFORCE)
    for _ in range(5):
        assert db.reset(folder, SESSION) == ""
    assert len(list(folder.glob("*.json"))) == 1


def test_reset_rewrite_applies_pruning_and_spares_other_tripped_files(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(db, "MAX_FILES", 3)
    feed(folder, ["deny"] * 3, ENFORCE, "keeper")
    feed(folder, ["allow"], ENFORCE, "seed")
    feed(folder, ["deny"] * 3, ENFORCE, "mine")
    clean = next(p for p in folder.glob("*.json") if p.read_text().endswith('"tripped":false}'))
    for i in range(10):  # surplus untripped files that no record() call has pruned
        (folder / f"{i:032x}.json").write_text(clean.read_text())
    db.reset(folder, "mine")  # rewrites an existing tripped file, then prunes the others
    now = time.time()
    assert db.check(folder, "keeper", ENFORCE, now=now).refuse
    assert not db.check(folder, "mine", ENFORCE, now=now).tripped
    assert len(list(folder.glob("*.json"))) <= 3 + 2  # untripped under the cap, plus the tripped keeper and mine


# Copilot threads on PR 1043: exact schema version, closed set of decisions, no per-guard claim.
@pytest.mark.parametrize("version", [True, 1.0, "1", None, [1]])
def test_schema_version_must_be_an_exact_int(folder: Path, version: object) -> None:
    feed(folder, ["allow"], ENFORCE)
    path = next(folder.glob("*.json"))
    path.write_text(json.dumps({"v": version, "outcomes": [], "streak": 0, "tripped": False}))
    verdict = db.check(folder, SESSION, ENFORCE, now=time.time())
    assert verdict.refuse and verdict.diagnostic == "state-corrupt"


@pytest.mark.parametrize("decision", ["denied", "DENY", "Deny", "", "block", "denny"])
def test_unknown_decision_is_rejected_and_changes_nothing(folder: Path, decision: str) -> None:
    feed(folder, ["deny", "deny"], ENFORCE)
    before = next(folder.glob("*.json")).read_text()
    assert db.record(folder, SESSION, decision, ENFORCE, now=1000.0) == "decision-unknown"
    assert next(folder.glob("*.json")).read_text() == before  # the streak was not reset
    feed(folder, ["deny"], ENFORCE)
    assert db.check(folder, SESSION, ENFORCE, now=1000.0).tripped


def test_unknown_decision_on_a_new_session_creates_no_file(folder: Path) -> None:
    assert db.record(folder, SESSION, "denied", ENFORCE, now=1000.0) == "decision-unknown"
    assert not folder.exists() or not list(folder.glob("*.json"))


def test_replay_reports_and_skips_unknown_decisions() -> None:
    log = rows(["deny", "deny", "denied", "deny"])  # the typo must not end the streak
    result = db.replay(log, db.parse_config({}))
    assert result.unknown == 1 and result.decisions == 3 and result.streak_trips == 1


def test_state_folder_and_explicit_mode(tmp_path: Path) -> None:
    xdg = tmp_path / "xdg-state"
    assert db.state_folder({"XDG_STATE_HOME": str(xdg)}) == xdg / "safo" / "denial-breaker"
    assert db.state_folder({"HOME": str(tmp_path)}) == tmp_path / ".local" / "state" / "safo" / "denial-breaker"
    assert db.state_folder({}) is None
    assert db.explicit_mode({}) is None
    assert db.explicit_mode({"SAFO_DENIAL_BREAKER": "report"}) == "report"
    assert db.explicit_mode({"SAFO_DENIAL_BREAKER": "ENFORCE"}) == "enforce"
    assert db.explicit_mode({"SAFO_DENIAL_BREAKER": "off"}) is None


def test_log_soak_records_bounded_enum_only_and_refuses_symlinks(folder: Path, tmp_path: Path) -> None:
    cfg = Config(mode="report")
    assert db.log_soak(folder, SESSION, "would-trip", cfg, now=1234.0) == ""
    soak = folder / db.SOAK_LOG
    assert stat.S_IMODE(soak.stat().st_mode) == 0o600
    rows_out = [json.loads(line) for line in soak.read_text().splitlines()]
    assert len(rows_out) == 1
    assert rows_out[0]["event"] == "would-trip"
    assert rows_out[0]["mode"] == "report"
    assert SESSION not in soak.read_text()
    assert db.log_soak(folder, SESSION, "bad-event", cfg, now=1234.0) == "event-unknown"
    assert db.log_soak(folder, "", "would-trip", cfg, now=1234.0) == "session-invalid"
    # Symlinked soak log is refused and never followed.
    target = tmp_path / "outside.jsonl"
    target.write_text("")
    soak.unlink()
    soak.symlink_to(target)
    assert db.log_soak(folder, SESSION, "would-trip", cfg, now=1234.0) == "state-unavailable"
    assert target.read_text() == ""
