# SPDX-License-Identifier: Apache-2.0
"""#1084 round 8: the guard learns the hook timeout the host really gives it (SAFO_GUARD_TIMEOUT from the installed
entry, else the old 10 s), plans every deadline inside it, and never starts a key prompt it would be killed in."""

from __future__ import annotations

import datetime as dt
import io
import json
import threading
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest

from hooksdata import agents_file, dispatch, hooks, set_mode, set_probe
from safo import exempt_touch, exemptions, geminisign
from safo import hooks as dispatch_hooks
from safo.context import LocalContext
from safo.modes import hooks as mode_hooks
from test_exemptions_1084 import (
    PAID_BRIEF,
    Toucher,
    entry_for_today,
    run_real,
    stand_in_verify,
    write,
)


@pytest.fixture(autouse=True)
def _verifier(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(geminisign, "verify", stand_in_verify)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, 10),  # nothing declared: the old budget
        ("20", 20),
        ("1", 1),
        ("60", 60),
        (" 20 ", 20),
        ("0", 10),
        ("61", 10),
        ("-5", 10),
        ("+20", 10),
        ("20.5", 10),
        ("2e1", 10),
        ("", 10),
        ("abc", 10),
        ("٢٠", 10),  # non-ASCII digits
        ("020", 10),
        ("1" * 500, 10),
    ],
)
def test_the_declared_timeout_is_believed_only_when_it_is_a_whole_number_from_1_to_60(
    raw: str | None, expected: int
) -> None:
    env = {} if raw is None else {"SAFO_GUARD_TIMEOUT": raw}
    assert dispatch_hooks.installed_guard_timeout(env) == expected


def test_the_budget_is_the_smaller_of_the_installed_and_the_built_in_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    assert mode_hooks.budget_total() == 20.0  # outside a guard run: the constant
    monkeypatch.setattr(mode_hooks, "_installed_timeout", 10)
    assert mode_hooks.budget_total() == 10.0 and mode_hooks.budget_points(100.0) == (107.0, 108.0, 109.0)
    monkeypatch.setattr(mode_hooks, "_installed_timeout", 60)
    assert mode_hooks.budget_total() == 20.0  # never more than the built-in one
    monkeypatch.setattr(mode_hooks, "_installed_timeout", 20)
    assert mode_hooks.budget_points(100.0) == (117.0, 118.0, 119.0)


def _setup(home: Path, tmp_path: Path) -> tuple[Path, str]:
    value = exemptions.brief_digest(PAID_BRIEF, "sonnet", "general-purpose")
    entries = [
        entry_for_today(rule=rule, match="digest", value=value, nonce=f"{n:032x}")
        for n, rule in enumerate(exemptions.DIGEST_ONLY)
    ]
    path = write(tmp_path / "exemptions.yaml", entries)
    agents = agents_file(tmp_path / "agents.yaml")
    set_mode(home, "warn")
    set_probe(home, reachable=False, agents=agents)
    return path, PAID_BRIEF


def _hook(home: Path, tmp_path: Path, path: Path, **extra: str) -> tuple[str, list[dict[str, Any]]]:
    return run_real(home, tmp_path, dispatch(prompt=PAID_BRIEF, tracked=False), {"SAFO_EXEMPTIONS": str(path), **extra})


@pytest.mark.parametrize("declared", [None, "10", "garbage", "99999", "61"])
def test_without_a_believable_20_s_entry_no_prompt_is_started_and_the_notice_names_the_setting(
    _private_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, declared: str | None
) -> None:
    path, _ = _setup(_private_home, tmp_path)
    touched = Toucher()
    monkeypatch.setattr(exempt_touch, "sign", lambda ctx, payload, label, timeout: touched(payload, label, timeout))
    extra = {} if declared is None else {"SAFO_GUARD_TIMEOUT": declared}
    out, log = _hook(_private_home, tmp_path, path, **extra)
    data = json.loads(out)["hookSpecificOutput"]
    assert data["permissionDecision"] == "deny" and touched.calls == []  # never started
    text = data["additionalContext"] + data["permissionDecisionReason"]
    assert "SAFO_GUARD_TIMEOUT" in text and "settings.json" in text and "allows 10 s" in text
    assert log[-1]["decision"] == "deny"


def test_with_a_20_s_entry_the_full_15_s_window_is_offered(
    _private_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path, _ = _setup(_private_home, tmp_path)
    touched = Toucher()
    monkeypatch.setattr(exempt_touch, "sign", lambda ctx, payload, label, timeout: touched(payload, label, timeout))
    out, _ = _hook(_private_home, tmp_path, path, SAFO_GUARD_TIMEOUT="20")
    assert "permissionDecision" not in out and len(touched.calls) == 2
    assert touched.calls[0][2] == exemptions.TOUCH_SECONDS == 15.0


def test_the_old_budget_still_writes_its_decision_by_8_s_and_the_state_is_cleared_after_a_run(
    _private_home: Path, tmp_path: Path
) -> None:
    path, _ = _setup(_private_home, tmp_path)
    _hook(_private_home, tmp_path, path, SAFO_GUARD_TIMEOUT="10")
    assert mode_hooks._installed_timeout is None  # a run does not leak its budget into the next


@pytest.mark.parametrize("published", [False, True])
def test_exemption_worker_alive_after_join_marks_overrun_and_keeps_denial(
    monkeypatch: pytest.MonkeyPatch, published: bool
) -> None:
    ctx = LocalContext(io.StringIO(), {}, dt.datetime.now(dt.UTC))
    run = mode_hooks.Run()
    denial = dispatch_hooks.Verdict(("rule",), ("reason",), "sonnet", False, False)
    allowed = dispatch_hooks.Verdict((), (), "sonnet", False, False)
    monkeypatch.setattr(exemptions, "apply", Mock(return_value=exemptions.Outcome(allowed, denial.rules)))
    worker = Mock()
    worker.is_alive.return_value = True

    def thread(*, target: Any, **kwargs: Any) -> Mock:
        # A worker can publish its result just before join returns and still be alive.
        if published:
            worker.join.side_effect = lambda timeout: target()
        return worker

    monkeypatch.setattr(threading, "Thread", thread)
    verdict, exempted, notices = mode_hooks.apply_exemptions(ctx, {}, denial, 10.0, run=run)
    worker.join.assert_called_once()
    assert run.overran
    assert verdict is denial and exempted == ()
    assert [code for _, code in notices] == ["exemption-ignored"]


SETTINGS_OLD = {
    "hooks": {
        "PreToolUse": [
            {
                "matcher": "Agent|Task|Bash",
                "hooks": [{"type": "command", "command": "/usr/bin/safo-guard --agents /a.yaml", "timeout": 10}],
            }
        ]
    }
}


def _status(home: Path, tmp_path: Path, settings: dict[str, Any], **env: str) -> str:
    target = tmp_path / "settings.json"
    target.write_text(json.dumps(settings))
    code, out, _ = hooks("status", "--settings", str(target), home=home, env=env)
    assert code == 0
    return out


def test_status_reports_an_installed_timeout_that_does_not_match(_private_home: Path, tmp_path: Path) -> None:
    out = _status(_private_home, tmp_path, SETTINGS_OLD)
    line = next(ln for ln in out.splitlines() if "guard timeout" in ln)
    assert "MISMATCH" in line and "timeout 10" in line and "SAFO_GUARD_TIMEOUT" in line and "20" in line


def test_status_reports_a_match_when_the_hook_and_the_env_block_agree(_private_home: Path, tmp_path: Path) -> None:
    good = json.loads(json.dumps(SETTINGS_OLD))
    good["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] = 20
    good["env"] = {"SAFO_GUARD_TIMEOUT": "20"}
    line = next(ln for ln in _status(_private_home, tmp_path, good).splitlines() if "guard timeout" in ln)
    assert "ok (20 s" in line
    only_hook = json.loads(json.dumps(good))
    del only_hook["env"]
    line = next(ln for ln in _status(_private_home, tmp_path, only_hook).splitlines() if "guard timeout" in ln)
    assert "MISMATCH" in line and "unset" in line


def test_status_reports_a_hook_timeout_that_is_still_10_even_when_the_env_says_20(
    _private_home: Path, tmp_path: Path
) -> None:
    half = json.loads(json.dumps(SETTINGS_OLD))
    half["env"] = {"SAFO_GUARD_TIMEOUT": "20"}
    line = next(ln for ln in _status(_private_home, tmp_path, half).splitlines() if "guard timeout" in ln)
    assert "MISMATCH" in line and "hook timeout 10" in line
