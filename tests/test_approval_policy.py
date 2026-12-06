# SPDX-License-Identifier: Apache-2.0
"""Approval policy floor tests."""

from dataclasses import replace
from pathlib import Path

import pytest

from agentsdata import agents_with
from safo import geminisign, guardlog, hooks


def test_floor_blocks_token(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "policy"
    path.write_text('{"version":1,"method_floor":"key","gated_models":["opus"]}')
    monkeypatch.setattr(hooks, "APPROVAL_POLICY_PATH", path)
    monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
    monkeypatch.setattr(hooks, "_consume_key_approval", lambda *args: None)
    doc = agents_with()
    doc = replace(doc, hooks=replace(doc.hooks, approval_method="token"))
    verdict = hooks.check_dispatch(doc, {"model": "opus", "prompt": "OPUS-APPROVED"}, False)
    assert hooks.APPROVAL in verdict.rules
    assert hooks.log_record("2026-01-01T00:00:00", "deny", "block", verdict, False)["downgrade_blocked"] is True


def test_invalid_policy_and_absent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "policy"
    monkeypatch.setattr(hooks, "APPROVAL_POLICY_PATH", path)
    assert hooks.approval_policy()[0] == "none"
    path.write_text('{"version":1,"version":1}')
    monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
    doc = agents_with()
    assert hooks.APPROVAL in hooks.check_dispatch(doc, {"model": "opus", "prompt": "OPUS-APPROVED"}, False).rules
    assert hooks.APPROVAL not in hooks.check_dispatch(doc, {"model": "sonnet"}, False).rules


def test_policy_gates_model_and_alarm(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "policy"
    path.write_text('{"version":1,"method_floor":"key","gated_models":["SONNET"]}')
    monkeypatch.setattr(hooks, "APPROVAL_POLICY_PATH", path)
    monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
    monkeypatch.setattr(hooks, "_consume_key_approval", lambda *args: None)
    doc = agents_with()
    assert hooks.APPROVAL in hooks.check_dispatch(doc, {"model": "sonnet"}, False).rules
    path.unlink()
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 1)
    doc = replace(doc, hooks=replace(doc.hooks, approval_method="token"))
    verdict = hooks.check_dispatch(doc, {"model": "sonnet"}, False)
    row = hooks.log_record("2026-01-01T00:00:00", "allow", "block", verdict, False)
    assert row["weaker_than_enrolled"] is True
    assert guardlog.valid_record(row)
    row["weaker_than_enrolled"] = 1
    assert not guardlog.valid_record(row)


def test_log_omits_false_approval_flags() -> None:
    verdict = hooks.Verdict((), (), "sonnet", False, False)
    row = hooks.log_record("2026-01-01T00:00:00", "allow", "block", verdict, False)
    assert "downgrade_blocked" not in row
    assert "weaker_than_enrolled" not in row
    assert guardlog.valid_record(row)
