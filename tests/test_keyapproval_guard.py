# SPDX-License-Identifier: Apache-2.0
"""Model approvals are enforced at the dispatch boundary."""

from dataclasses import replace

import pytest

from agentsdata import agents_with
from safo import hooks, keyapproval


def test_key_approval_allows_gated_dispatch(monkeypatch: pytest.MonkeyPatch) -> None:
    doc = agents_with()
    doc = replace(doc, hooks=replace(doc.hooks, approval_methods=("key",)))
    monkeypatch.setattr(hooks, "_consume_key_approval", lambda model: True)
    verdict = hooks.check_dispatch(doc, {"model": "opus", "prompt": "local-llm: n/a - code"}, False)
    assert hooks.APPROVAL not in verdict.rules
    assert verdict.approval_method == "key"


def test_token_method_and_key_only(monkeypatch: pytest.MonkeyPatch) -> None:
    doc = agents_with()
    monkeypatch.setattr(hooks, "_consume_key_approval", lambda model: False)
    prompt = {"model": "opus", "prompt": "OPUS-APPROVED local-llm: n/a - code"}
    verdict = hooks.check_dispatch(doc, prompt, False)
    assert verdict.approval_method == "token"
    assert hooks.log_record("2026-01-01T00:00:00", "allow", "block", verdict, False)["method"] == "token"
    doc = replace(doc, hooks=replace(doc.hooks, approval_methods=("key",)))
    assert hooks.APPROVAL in hooks.check_dispatch(doc, prompt, False).rules
    assert hooks.APPROVAL not in hooks.check_dispatch(doc, {"model": "sonnet"}, False).rules


def test_store_failure_denies_gated_only(monkeypatch: pytest.MonkeyPatch) -> None:
    doc = agents_with()
    doc = replace(doc, hooks=replace(doc.hooks, approval_methods=("key",)))

    def broken(*args: object, **kwargs: object) -> None:
        raise ValueError("invalid configuration")

    monkeypatch.setattr(keyapproval, "Store", broken)
    assert hooks.APPROVAL in hooks.check_dispatch(doc, {"model": "opus"}, False).rules
    assert hooks.APPROVAL not in hooks.check_dispatch(doc, {"model": "sonnet"}, False).rules


def test_approval_methods_validation() -> None:
    import pytest

    from safo.agentsfile import _hooks
    from safo.errors import ConfigError
    from safo.schema import Reader

    assert _hooks(Reader("test"), {}).approval_methods == ("key", "token")
    assert _hooks(Reader("test"), {"approval_methods": ["key"]}).approval_methods == ("key",)
    for invalid in ([], ["key", "key"], ["other"], "key"):
        with pytest.raises(ConfigError):
            _hooks(Reader("test"), {"approval_methods": invalid})
