# SPDX-License-Identifier: Apache-2.0
"""Model approvals are enforced at the dispatch boundary."""

from dataclasses import replace

import pytest

from agentsdata import agents_with
from safo import hooks, keyapproval


def test_key_approval_allows_gated_dispatch(monkeypatch: pytest.MonkeyPatch) -> None:
    doc = agents_with()
    doc = replace(doc, hooks=replace(doc.hooks, approval_method="key"))
    monkeypatch.setattr(hooks, "_consume_key_approval", lambda *args: True)
    verdict = hooks.check_dispatch(doc, {"model": "opus", "prompt": "local-llm: n/a - code"}, False)
    assert hooks.APPROVAL not in verdict.rules
    assert verdict.approval_method == "key"


def test_token_method_and_key_only(monkeypatch: pytest.MonkeyPatch) -> None:
    doc = agents_with()
    monkeypatch.setattr(hooks, "_consume_key_approval", lambda *args: False)
    prompt = {"model": "opus", "prompt": "OPUS-APPROVED local-llm: n/a - code"}
    verdict = hooks.check_dispatch(doc, prompt, False)
    assert verdict.approval_method == "token"
    assert hooks.log_record("2026-01-01T00:00:00", "allow", "block", verdict, False)["method"] == "token"
    doc = replace(doc, hooks=replace(doc.hooks, approval_method="key"))
    assert hooks.APPROVAL in hooks.check_dispatch(doc, prompt, False).rules
    assert hooks.APPROVAL not in hooks.check_dispatch(doc, {"model": "sonnet"}, False).rules


def test_store_failure_denies_gated_only(monkeypatch: pytest.MonkeyPatch) -> None:
    doc = agents_with()
    doc = replace(doc, hooks=replace(doc.hooks, approval_method="key"))

    def broken(*args: object, **kwargs: object) -> None:
        raise ValueError("invalid configuration")

    monkeypatch.setattr(keyapproval, "Store", broken)
    assert hooks.APPROVAL in hooks.check_dispatch(doc, {"model": "opus"}, False).rules
    assert hooks.APPROVAL not in hooks.check_dispatch(doc, {"model": "sonnet"}, False).rules


def test_approval_method_validation() -> None:
    from safo.agentsfile import _hooks
    from safo.errors import ConfigError
    from safo.schema import Reader

    assert _hooks(Reader("test"), {"approval_method": "key"}).approval_method == "key"
    for invalid in ([], ["key"], "other", 1):
        with pytest.raises(ConfigError):
            _hooks(Reader("test"), {"approval_method": invalid})


def test_denied_dispatch_does_not_consume_key(monkeypatch: pytest.MonkeyPatch) -> None:
    doc = agents_with()
    doc = replace(doc, hooks=replace(doc.hooks, approval_method="key"))
    calls: list[object] = []

    def consume(*args: object) -> bool:
        calls.append(args)
        return True

    monkeypatch.setattr(hooks, "_consume_key_approval", consume)
    verdict = hooks.check_dispatch(doc, {"model": "opus", "prompt": ""}, True)
    assert hooks.NO_LOCAL_STEP in verdict.rules
    assert not calls
    assert verdict.approval_method is None


def test_denial_writes_escaped_challenge(tmp_path: object, monkeypatch: pytest.MonkeyPatch) -> None:
    from pathlib import Path

    path = Path(str(tmp_path))
    monkeypatch.setenv("XDG_STATE_HOME", str(path))
    doc = agents_with()
    doc = replace(doc, hooks=replace(doc.hooks, approval_method="key"))
    prompt = "local-llm: n/a code\nissue: example\x00"
    verdict = hooks.check_dispatch(doc, {"model": "opus", "prompt": prompt}, False)
    ident = keyapproval.digest("opus", prompt)[:12]
    assert hooks.APPROVAL in verdict.rules
    assert ident in " ".join(verdict.reasons)
    store = keyapproval.Store(path / "safo/model-approvals", path / "signers", path / "revoked")
    import datetime as dt

    challenge = store.challenges(dt.datetime.now(dt.UTC))[0]
    assert "\\u0000" in challenge.excerpt
    assert challenge.issue.startswith("issue:")


def test_model_less_fork_token_requires_enabled_method() -> None:
    doc = agents_with()
    dispatch = {"subagent_type": "fork", "prompt": "OPUS-APPROVED local-llm: n/a - code"}
    assert hooks.UNKNOWN_MODEL not in hooks.check_dispatch(doc, dispatch, False).rules
    doc = replace(doc, hooks=replace(doc.hooks, approval_method="key"))
    assert hooks.UNKNOWN_MODEL in hooks.check_dispatch(doc, dispatch, False).rules


def test_scalar_approval_method_default() -> None:
    from safo.agentsfile import _hooks
    from safo.schema import Reader

    assert _hooks(Reader("test"), {}).approval_method is None


def test_key_mode_token_cannot_allow_unknown_model() -> None:
    doc = agents_with()
    doc = replace(doc, hooks=replace(doc.hooks, approval_method="key"))
    verdict = hooks.check_dispatch(doc, {"model": "invented", "prompt": "OPUS-APPROVED"}, False)
    assert hooks.UNKNOWN_MODEL in verdict.rules


def test_effective_method_enrollment_and_explicit_override() -> None:
    from safo.agentsfile import _hooks
    from safo.schema import Reader

    default = _hooks(Reader("test"), {})
    explicit = _hooks(Reader("test"), {"approval_method": "token"})
    assert hooks.effective_method(default, 1) == "key"
    assert hooks.effective_method(default, 0) == "token"
    assert hooks.effective_method(explicit, 1) == "token"


def test_unavailable_store_denies_with_reason(monkeypatch: pytest.MonkeyPatch) -> None:
    doc = agents_with()
    doc = replace(doc, hooks=replace(doc.hooks, approval_method="key"))

    def unavailable(*args: object) -> None:
        raise keyapproval.StoreUnavailable("unavailable")

    monkeypatch.setattr(hooks, "_consume_key_approval", unavailable)
    verdict = hooks.check_dispatch(doc, {"model": "opus"}, False)
    assert hooks.APPROVAL in verdict.rules
    assert "the approval store is unavailable" in verdict.reasons


def test_replay_is_logged(monkeypatch: pytest.MonkeyPatch) -> None:
    doc = agents_with()
    doc = replace(doc, hooks=replace(doc.hooks, approval_method="key"))
    monkeypatch.setattr(hooks, "_consume_key_approval", lambda *args: (None, True))
    verdict = hooks.check_dispatch(doc, {"model": "opus"}, False)
    assert hooks.log_record("2026-01-01T00:00:00", "deny", "block", verdict, False)["replay_refused"] is True
