# SPDX-License-Identifier: Apache-2.0
"""Public decision and exposure behavior across visibility changes."""

import os
from pathlib import Path

import pytest

from safo import idea_gate_io
from test_idea_gate import Fakes
from test_idea_gate_routes import ledger_records
from test_idea_gate_routes_round3 import Flips, file_with


@pytest.mark.parametrize(
    ("answers", "product", "override", "expected_code", "expected_lookups"),
    [
        (answers, product, override, code, lookups)
        for answers, private_code, private_lookups in [
            ((False, False, False), 0, 3),
            ((False, False, True), 2, 3),
            ((True, False, True), 1, 1),
            ((True, True, True), 1, 1),
            ((True, True, False), 1, 1),
            ((False, True, True), 1, 2),
            ((True, False, False), 1, 1),
            ((False, True, False), 1, 2),
        ]
        for product, override, code, lookups in [
            (True, False, 0, 2),
            (False, True, 0, 3 if not answers[1] else 2),
            (False, False, private_code, private_lookups),
        ]
    ],
)
def test_visibility_decision_matrix(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    answers: tuple[bool, bool, bool],
    product: bool,
    override: bool,
    expected_code: int,
    expected_lookups: int,
) -> None:
    monkeypatch.setattr(
        idea_gate_io, "open_ledger", lambda path: os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    )
    fake = Fakes(tmp_path)
    flips = Flips(fake, *answers)
    extra = ["--class", "product" if product else "homelab"]
    if override:
        extra.append("--allow-public")
    body = "public-ok: generic security tracking, no private detail" if override else "b"
    code, _, err = file_with(fake, flips, *extra, body=body)
    exposed_rows = [row for row in ledger_records(fake) if row.get("outcome") == "exposed"]
    assert code == expected_code
    assert ("EXPOSED" in err) == (expected_code == 2)
    assert len(exposed_rows) == (1 if expected_code == 2 else 0)
    assert flips.events.count("lookup") == expected_lookups
