# SPDX-License-Identifier: Apache-2.0
"""#1094: every rule id the guard can emit must be accepted by the audit log, or the row is lost."""

import re
from pathlib import Path

import pytest

from safo import guardlog, hooks

SRC = Path(hooks.__file__).resolve().parent


def _literal_ids() -> set[str]:
    """Literal ids passed to rules.append(...) or written as Verdict((...,), ...) in the hook sources."""
    found: set[str] = set()
    for path in (SRC / "hooks.py", SRC / "modes" / "hooks.py"):
        text = path.read_text(encoding="utf-8")
        found.update(re.findall(r'rules\.append\("([a-z][a-z-]+)"\)', text))
        found.update(re.findall(r'Verdict\(\("([a-z][a-z-]+)",\)', text))
    return found


def _emitted_ids() -> set[str]:
    """The canonical registry (hooks.RULES) plus the ids emitted outside it: approval ids and the literal scan."""
    return set(hooks.RULES) | set(hooks.ALWAYS_BLOCK) | _literal_ids()


def test_every_emitted_rule_id_is_in_guardlog_rule_ids() -> None:
    emitted = _emitted_ids()
    # loose collection, strict assertion: the scan must find the known literal ids, or the scan is broken
    assert {"approval-unavailable", "approval-required"} <= emitted
    assert len(emitted) >= 10
    assert sorted(emitted - set(guardlog.RULE_IDS)) == []


def test_new_registry_rule_missing_from_rule_ids_is_caught(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hooks, "RULES", (*hooks.RULES, "fake-new-rule"))
    assert "fake-new-rule" in _emitted_ids()
    assert sorted(_emitted_ids() - set(guardlog.RULE_IDS)) == ["fake-new-rule"]


def test_scan_bites_on_an_unknown_id() -> None:
    assert "not-a-rule" not in guardlog.RULE_IDS
    assert "not-a-rule" not in _emitted_ids()


def test_approval_required_record_is_valid_and_written(tmp_path: Path) -> None:
    verdict = hooks.Verdict(("approval-required",), ("a key approval is required",), "", False, False)
    row = hooks.log_record("2026-11-30T12:00:00", "deny", "block", verdict, True)
    assert row["rules"] == ["approval-required"]
    assert guardlog.valid_record(row)
    path = tmp_path / "log.jsonl"
    hooks.append_log(path, row)
    assert guardlog.read_log(path)[0]["rules"] == ["approval-required"]
