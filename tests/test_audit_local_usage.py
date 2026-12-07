# SPDX-License-Identifier: Apache-2.0
"""Audit exposes local usage results."""

from pathlib import Path

from safo.modes.audit import local_usage


def test_missing_logs_report_no_data(tmp_path: Path) -> None:
    assert local_usage({"HOME": str(tmp_path)}) == ([], ["local-first-usage: no data"])
