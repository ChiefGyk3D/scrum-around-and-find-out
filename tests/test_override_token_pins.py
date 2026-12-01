# SPDX-License-Identifier: Apache-2.0
"""Pins for cases already passing before the override token fix."""

from safo import guardlog, hooks, paceroute


def test_old_rows_remain_valid() -> None:
    row = hooks.log_record("2026-11-30T12:00:00", "allow", "warn", None, True)
    assert guardlog.valid_record(row)
    assert guardlog.valid_record({**row, "override": True})


def test_approval_without_reason_does_not_override() -> None:
    assert paceroute.route_findings("class: text-local", True, "hard", approved=True)
