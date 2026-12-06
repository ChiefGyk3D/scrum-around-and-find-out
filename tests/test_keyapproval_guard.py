# SPDX-License-Identifier: Apache-2.0
"""Model approvals are enforced at the dispatch boundary."""

from dataclasses import replace

from agentsdata import agents_with
from safo import hooks


def test_key_approval_allows_gated_dispatch(monkeypatch) -> None:
    doc = agents_with()
    doc = replace(doc, hooks=replace(doc.hooks, approval_methods=("key",)))
    monkeypatch.setattr(hooks, "_consume_key_approval", lambda model: True)
    verdict = hooks.check_dispatch(doc, {"model": "opus", "prompt": "local-llm: n/a - code"}, False)
    assert hooks.APPROVAL not in verdict.rules
    assert verdict.approval_method == "key"
