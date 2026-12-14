# SPDX-License-Identifier: Apache-2.0
"""#1084 round 6: a one-shot (paid-use) exemption needs a fresh key touch at the moment it is used.

The owner runs `safo exempt use`, touches the key, and a short-lived token that binds the rule, the scope value, the
entry, the exact request digest and a fresh nonce lands in a private directory. The guard honors the entry only with
a valid fresh token, and deletes the token as it uses it. No consumed list is read or trusted any more.
"""

from __future__ import annotations

import datetime as dt
import json
import os
from pathlib import Path
from typing import Any

import pytest

from safo import exemptions, geminisign
from safo.exemptions import State
from test_exemptions_1084 import (
    PAID_BRIEF,
    TODAY,
    make,
    paid_entry,
    put_token,
    run_apply,
    stand_in_verify,
    verdict,
    write,
)


@pytest.fixture(autouse=True)
def _verifier(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(geminisign, "verify", stand_in_verify)


def test_a_paid_rule_without_a_touch_at_use_is_not_exempted(tmp_path: Path) -> None:
    path = write(tmp_path / "e.yaml", [paid_entry()])
    out = run_apply(path, verdict("gemini-paid"), PAID_BRIEF)
    assert out.exempted == () and out.verdict.rules == ("gemini-paid",)
    assert out.notices[-1][1] == "exemption-ignored" and "fresh key touch" in out.notices[-1][0]
    assert "safo exempt use" in out.notices[-1][0]


@pytest.mark.parametrize("rule", exemptions.DIGEST_ONLY)
def test_a_fresh_token_exempts_one_dispatch_and_is_used_up_with_no_state_involved(tmp_path: Path, rule: str) -> None:
    entry = paid_entry(rule)
    path = write(tmp_path / "e.yaml", [entry])
    token = put_token(path, entry)
    assert run_apply(path, verdict(rule), PAID_BRIEF).exempted == (rule,)
    assert not token.exists()  # the use consumed it
    again = run_apply(path, verdict(rule), PAID_BRIEF)
    assert again.exempted == () and again.verdict.rules == (rule,)
    assert not hasattr(exemptions.load_state(exemptions.state_path(path)), "consumed")


def test_clearing_or_rewriting_the_state_file_cannot_replay_a_used_one_shot(tmp_path: Path) -> None:
    entry = paid_entry()
    path = write(tmp_path / "e.yaml", [entry])
    put_token(path, entry)
    assert run_apply(path, verdict("gemini-paid"), PAID_BRIEF).exempted == ("gemini-paid",)
    exemptions.save_state(exemptions.state_path(path), State(0))  # what an agent that clears the state would write
    assert run_apply(path, verdict("gemini-paid"), PAID_BRIEF).exempted == ()
    exemptions.state_path(path).write_text(json.dumps({"version": 1, "generation": 0, "consumed": []}))
    exemptions.state_path(path).chmod(0o600)
    assert run_apply(path, verdict("gemini-paid"), PAID_BRIEF).exempted == ()  # and the old shape is refused outright


def test_a_restored_signed_file_does_not_revive_a_used_one_shot(tmp_path: Path) -> None:
    entry = paid_entry()
    path = write(tmp_path / "e.yaml", [entry])
    saved = path.read_text()
    put_token(path, entry)
    assert run_apply(path, verdict("gemini-paid"), PAID_BRIEF).exempted == ("gemini-paid",)
    path.write_text(saved)
    path.chmod(0o600)
    assert run_apply(path, verdict("gemini-paid"), PAID_BRIEF).exempted == ()


@pytest.mark.parametrize(
    ("over", "why"),
    [
        ({"age": 301}, "stale"),
        ({"age": -60}, "from the future"),
        ({"rule": "gemini-material"}, "another rule"),
        ({"value": "0" * 64}, "another scope value"),
        ({"ident": "1" * 64}, "another entry"),
        ({"request": "2" * 64}, "another request"),
        ({"signed": False}, "unsigned"),
    ],
)
def test_a_token_that_does_not_bind_this_dispatch_is_not_honored_and_is_left_alone(
    tmp_path: Path, over: dict[str, Any], why: str
) -> None:
    entry = paid_entry()
    path = write(tmp_path / "e.yaml", [entry])
    token = put_token(path, entry, **over)
    out = run_apply(path, verdict("gemini-paid"), PAID_BRIEF)
    assert out.exempted == () and out.verdict.rules == ("gemini-paid",), why
    assert token.exists()


def test_a_token_for_the_same_text_sent_to_another_model_is_not_honored(tmp_path: Path) -> None:
    digest = exemptions.brief_digest(PAID_BRIEF, "sonnet", "general")
    entry = make(rule="gemini-paid", match="digest", value=digest)
    path = write(tmp_path / "e.yaml", [entry])
    put_token(path, entry, request=digest)
    kinds = {"model": "opus", "subagent_type": "general"}
    assert run_apply(path, verdict("gemini-paid"), PAID_BRIEF, **kinds).exempted == ()
    same = {"model": "sonnet", "subagent_type": "general"}
    assert run_apply(path, verdict("gemini-paid"), PAID_BRIEF, **same).exempted == ("gemini-paid",)


def test_a_token_cannot_be_used_after_its_entry_is_removed_or_expired(tmp_path: Path) -> None:
    entry = paid_entry()
    path = write(tmp_path / "e.yaml", [entry], listed=[])
    put_token(path, entry)
    assert run_apply(path, verdict("gemini-paid"), PAID_BRIEF).exempted == ()
    old = paid_entry(created=TODAY - dt.timedelta(days=9), expires=TODAY - dt.timedelta(days=2))
    path = write(tmp_path / "x.yaml", [old])
    put_token(path, old)
    assert run_apply(path, verdict("gemini-paid"), PAID_BRIEF).exempted == ()


def test_a_token_is_not_used_up_by_a_dispatch_that_stays_denied(tmp_path: Path) -> None:
    entry = paid_entry()
    path = write(tmp_path / "e.yaml", [entry])
    token = put_token(path, entry)
    out = run_apply(path, verdict("gemini-paid", "no-local-step"), PAID_BRIEF)
    assert out.exempted == () and out.verdict.rules == ("gemini-paid", "no-local-step")
    assert token.exists()
    assert run_apply(path, verdict("gemini-paid"), PAID_BRIEF).exempted == ("gemini-paid",)


def test_two_paid_rules_need_two_tokens_and_a_missing_one_uses_none(tmp_path: Path) -> None:
    paid, material = paid_entry("gemini-paid"), paid_entry("gemini-material", nonce="b" * 32)
    path = write(tmp_path / "e.yaml", [paid, material])
    first = put_token(path, paid)
    out = run_apply(path, verdict("gemini-paid", "gemini-material"), PAID_BRIEF)
    assert out.exempted == () and first.exists()
    second = put_token(path, material)
    out = run_apply(path, verdict("gemini-paid", "gemini-material"), PAID_BRIEF)
    assert out.exempted == ("gemini-paid", "gemini-material") and not first.exists() and not second.exists()


def test_a_token_that_cannot_be_deleted_is_not_honored(tmp_path: Path) -> None:
    entry = paid_entry()
    path = write(tmp_path / "e.yaml", [entry])
    token = put_token(path, entry)
    folder = exemptions.use_dir(path)
    folder.chmod(0o500)  # no unlinking from it
    try:
        out = run_apply(path, verdict("gemini-paid"), PAID_BRIEF)
    finally:
        folder.chmod(0o700)
    assert out.exempted == () and out.verdict.rules == ("gemini-paid",) and token.exists()


def test_hostile_files_in_the_token_directory_are_ignored(tmp_path: Path) -> None:
    entry = paid_entry()
    path = write(tmp_path / "e.yaml", [entry])
    folder = exemptions.use_dir(path)
    folder.mkdir(mode=0o700)
    (folder / "big.json").write_text("x" * 100_000)
    (folder / "bad.json").write_text("{not json")
    (folder / "list.json").write_text("[1, 2]")
    os.mkfifo(folder / "fifo.json")
    (folder / "link.json").symlink_to(tmp_path / "e.yaml")
    (folder / "world.json").write_text("{}")
    (folder / "world.json").chmod(0o666)
    assert run_apply(path, verdict("gemini-paid"), PAID_BRIEF).exempted == ()
    put_token(path, entry)
    assert run_apply(path, verdict("gemini-paid"), PAID_BRIEF).exempted == ("gemini-paid",)


def test_a_one_shot_entry_alone_does_not_make_a_missing_state_file_fatal_but_a_use_needs_it(tmp_path: Path) -> None:
    """Without a token the state is not needed for a one-shot entry; honoring a token records its nonce, so it is."""
    entry = paid_entry()
    path = write(tmp_path / "e.yaml", [entry], generation=1, state=False)
    assert not exemptions.needs_state(exemptions.load(path, TODAY), path)
    put_token(path, entry)
    assert run_apply(path, verdict("gemini-paid"), PAID_BRIEF).exempted == ()  # no state: nothing is recorded
    exemptions.pin(exemptions.state_path(path), 1, create=True)
    assert run_apply(path, verdict("gemini-paid"), PAID_BRIEF).exempted == ("gemini-paid",)


def test_time_limited_entries_are_unchanged_and_need_no_token(tmp_path: Path) -> None:
    path = write(tmp_path / "e.yaml", [make()])
    assert run_apply(path, verdict("no-issue")).exempted == ("no-issue",)
    assert run_apply(path, verdict("no-issue")).exempted == ("no-issue",)  # and it is not used up


def test_the_use_directory_is_protected_like_the_other_files() -> None:
    env = {"HOME": "/home/owner"}
    folder = "/home/owner/.config/safo/exemptions.use"
    for payload in (
        {"tool_name": "Write", "tool_input": {"file_path": f"{folder}/a.json", "content": "x"}},
        {"tool_name": "Bash", "tool_input": {"command": f"cp /tmp/t {folder}/a.json"}},
        {"tool_name": "Bash", "tool_input": {"command": "cat ~/.config/safo/exemptions.use/*"}},
    ):
        assert exemptions.writes_exemptions({"hook_event_name": "PreToolUse", **payload}, env) is True


# -- a copied token cannot be used a second time -------------------------------------------------------------------


def _copy_of(token: Path, tmp_path: Path) -> bytes:
    return token.read_bytes()


def test_a_copied_token_is_refused_the_second_time_even_inside_its_lifetime(tmp_path: Path) -> None:
    entry = paid_entry()
    path = write(tmp_path / "e.yaml", [entry])
    token = put_token(path, entry)
    saved = _copy_of(token, tmp_path)
    assert run_apply(path, verdict("gemini-paid"), PAID_BRIEF).exempted == ("gemini-paid",)
    assert not token.exists()
    token.write_bytes(saved)  # the replay: the same signed bytes put back
    token.chmod(0o600)
    out = run_apply(path, verdict("gemini-paid"), PAID_BRIEF)
    assert out.exempted == () and out.verdict.rules == ("gemini-paid",)
    assert out.notices[-1] == (exemptions.NOTICE_SAVE, "exemption-ignored")
    assert exemptions.load_state(exemptions.state_path(path)).used  # the nonce is on record


def test_a_replayed_copy_cannot_authorize_a_different_request(tmp_path: Path) -> None:
    entry = paid_entry()
    path = write(tmp_path / "e.yaml", [entry])
    token = put_token(path, entry)
    saved = _copy_of(token, tmp_path)
    assert run_apply(path, verdict("gemini-paid"), PAID_BRIEF).exempted == ("gemini-paid",)
    token.write_bytes(saved)
    token.chmod(0o600)
    other = run_apply(path, verdict("gemini-paid"), PAID_BRIEF + " changed")
    assert other.exempted == () and token.exists()


def test_a_cleared_nonce_record_with_a_missing_state_file_fails_closed(tmp_path: Path) -> None:
    entry = paid_entry()
    path = write(tmp_path / "e.yaml", [entry])
    put_token(path, entry)
    exemptions.state_path(path).unlink()
    out = run_apply(path, verdict("gemini-paid"), PAID_BRIEF)
    assert out.exempted == () and not exemptions.state_path(path).exists()


def test_nonce_records_are_pruned_after_a_token_can_no_longer_be_valid(tmp_path: Path) -> None:
    entry = paid_entry()
    path = write(tmp_path / "e.yaml", [entry])
    old = "a" * 32
    state = exemptions.state_path(path)
    state.write_text(json.dumps({"version": 1, "generation": 1, "used": [[old, 1]]}))
    state.chmod(0o600)
    put_token(path, entry)
    assert run_apply(path, verdict("gemini-paid"), PAID_BRIEF).exempted == ("gemini-paid",)
    nonces = [n for n, _ in exemptions.load_state(state).used]
    assert old not in nonces and len(nonces) == 1


@pytest.mark.parametrize(
    "used",
    ["x", [["short", 1]], [["a" * 32]], [["a" * 32, "1"]], [["a" * 32, 1]] * 300],
)
def test_a_damaged_nonce_record_fails_closed(tmp_path: Path, used: Any) -> None:
    path = write(tmp_path / "e.yaml", [make()])
    state = exemptions.state_path(path)
    state.write_text(json.dumps({"version": 1, "generation": 1, "used": used}))
    state.chmod(0o600)
    assert run_apply(path, verdict("no-issue")).exempted == ()


@pytest.mark.parametrize(
    "command",
    [
        "cat ~/.config/safo/exemptions.use/abc.json",
        "ls ~/.config/safo/exemptions.use",
        "cat /home/owner/.config/safo/exemptions.use/*",
        "cp ~/.config/safo/exemptions.use/x.json /tmp/y",
    ],
)
def test_no_plain_read_or_listing_of_the_token_directory_is_allowed(command: str) -> None:
    env = {"HOME": "/home/owner"}
    event = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command}}
    assert exemptions.writes_exemptions(event, env) is True
    plain = {"tool_name": "Bash", "tool_input": {"command": "cat ~/.config/safo/exemptions.yaml"}}
    assert (
        exemptions.writes_exemptions({"hook_event_name": "PreToolUse", **plain}, env) is False
    )  # reads of the rest stay
