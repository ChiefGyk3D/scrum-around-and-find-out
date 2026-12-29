# SPDX-License-Identifier: Apache-2.0
"""Model approvals are enforced at the dispatch boundary."""

from dataclasses import replace
from pathlib import Path

import pytest

from agentsdata import agents_with
from safo import hooks, keyapproval
from safo.modes import hooks as guard_defaults

assert guard_defaults.WATCHDOG_ENABLED is True


def test_key_approval_allows_gated_dispatch(monkeypatch: pytest.MonkeyPatch) -> None:
    doc = agents_with()
    doc = replace(doc, hooks=replace(doc.hooks, approval_method="key"))
    monkeypatch.setattr(hooks, "_consume_key_approval", lambda *args: True)
    verdict = hooks.check_dispatch(
        doc, {"model": "opus", "prompt": "local-llm: n/a - code implementation"}, False, data_class="public"
    )
    assert hooks.APPROVAL not in verdict.rules
    assert verdict.approval_method == "key"
    assert hooks.decide(verdict, "warn") == "allow"
    assert hooks.decide(verdict, "block") == "allow"


def test_token_method_and_key_only(monkeypatch: pytest.MonkeyPatch) -> None:
    doc = agents_with()
    monkeypatch.setattr(hooks, "_consume_key_approval", lambda *args: False)
    prompt = {"model": "opus", "prompt": "OPUS-APPROVED\nlocal-llm: n/a - code implementation"}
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
    verdict = hooks.check_dispatch(doc, {"model": "opus", "prompt": prompt}, False, data_class="public")
    ident = keyapproval.digest("opus", prompt)[:12]
    assert hooks.APPROVAL in verdict.rules
    message = " ".join(verdict.reasons)
    assert ident in message
    for fact in (
        "safo approve CHALLENGE_ID",
        "--key",
        "SAFO_APPROVAL_KEY",
        "hooks.approval_key_file",
        "real terminal",
        "interactive !",
        "PIN and touch",
        f"{keyapproval.CHALLENGE_LIFE_MINUTES} minutes",
    ):
        assert fact in message
    assert "issue: example" not in message
    store = keyapproval.Store(path / "safo/model-approvals", path / "signers", path / "revoked")
    import datetime as dt

    challenge = store.challenges(dt.datetime.now(dt.UTC))[0]
    assert "\\u0000" in challenge.excerpt
    assert challenge.issue.startswith("issue:")


def test_model_less_fork_token_cannot_bypass_unknown_model() -> None:
    doc = agents_with()
    dispatch = {"subagent_type": "fork", "prompt": "OPUS-APPROVED\nlocal-llm: n/a - code implementation"}
    assert hooks.UNKNOWN_MODEL in hooks.check_dispatch(doc, dispatch, False).rules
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
    verdict = hooks.check_dispatch(doc, {"model": "opus"}, False, data_class="public")
    assert hooks.APPROVAL in verdict.rules
    assert "the approval store is unavailable" in verdict.reasons


def test_replay_is_logged(monkeypatch: pytest.MonkeyPatch) -> None:
    doc = agents_with()
    doc = replace(doc, hooks=replace(doc.hooks, approval_method="key"))
    monkeypatch.setattr(hooks, "_consume_key_approval", lambda *args: (None, True))
    verdict = hooks.check_dispatch(doc, {"model": "opus"}, False, data_class="public")
    assert hooks.log_record("2026-01-01T00:00:00", "deny", "block", verdict, False)["replay_refused"] is True


def test_warn_mode_blocks_missing_key_but_warns_for_token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hooks, "_consume_key_approval", lambda *args: (None, False))
    doc = agents_with()
    event = {"model": "opus", "prompt": "local-llm: n/a - code implementation"}
    key_doc = replace(doc, hooks=replace(doc.hooks, approval_method="key"))
    token_doc = replace(doc, hooks=replace(doc.hooks, approval_method="token"))
    assert hooks.decide(hooks.check_dispatch(key_doc, event, False, data_class="public"), "warn") == "deny"
    assert hooks.decide(hooks.check_dispatch(token_doc, event, False, data_class="public"), "warn") == "warn"


@pytest.mark.parametrize("event", [{"subagent_type": "fork"}, {"model": "inherit"}, {"model": "invented"}])
def test_warn_mode_unknown_model_denies_in_every_approval_mode(
    event: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    monkeypatch.setattr(hooks, "_consume_key_approval", lambda *args: pytest.fail("unknown model consumed approval"))
    doc = agents_with()
    for method in ("key", "token"):
        configured = replace(doc, hooks=replace(doc.hooks, approval_method=method))
        verdict = hooks.check_dispatch(configured, event, False, data_class="public")
        assert hooks.UNKNOWN_MODEL in verdict.rules
        assert hooks.decide(verdict, "warn") == "deny"


@pytest.mark.parametrize("model", ["sonnet", "haiku"])
def test_warn_mode_key_leaves_ungated_models_alone(model: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    doc = agents_with()
    doc = replace(doc, hooks=replace(doc.hooks, approval_method="key"))
    assert hooks.decide(hooks.check_dispatch(doc, {"model": model}, False, data_class="public"), "warn") == "allow"


def test_failed_consumption_denies_with_plain_reason(tmp_path: object, monkeypatch: pytest.MonkeyPatch) -> None:
    from pathlib import Path
    from types import SimpleNamespace

    store = keyapproval.Store(Path(str(tmp_path)), Path(str(tmp_path)) / "signers", Path(str(tmp_path)) / "revoked")
    ident = "a" * 32
    monkeypatch.setattr(store, "find_valid", lambda *args: SimpleNamespace(id=ident, signer="key"))
    monkeypatch.setattr(store, "_read", lambda *args: ("record", "signature"))
    (Path(str(tmp_path)) / ident).write_text("record")

    def fail(*args: object) -> None:
        raise OSError("failed")

    monkeypatch.setattr(store, "_used_append", fail)
    monkeypatch.setattr(keyapproval, "Store", lambda *args: store)
    doc = agents_with()
    doc = replace(doc, hooks=replace(doc.hooks, approval_method="key"))
    verdict = hooks.check_dispatch(
        doc, {"model": "opus", "prompt": "local-llm: n/a - code implementation"}, False, data_class="public"
    )
    assert hooks.decide(verdict, "block") == "deny"
    assert "the approval could not be recorded" in verdict.reasons
    assert not store.consume(ident)


@pytest.mark.parametrize(
    "model,expected",
    [("opus", True), ("OPUS", True), ("claude-opus-test", True), ("", True), ("sonnet", False), ("mystery", True)],
)
def test_approval_failure_classification(model: str, expected: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    from safo.modes import hooks as mode_hooks

    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    assert mode_hooks.approval_may_be_required({"model": model}, agents_with()) is expected


@pytest.mark.parametrize(
    "model,denied",
    [("opus", True), ("sonnet", False), (None, True), ("claude-opus-5-5", True), ("claude-haiku-5-5", False)],
)
def test_corrupt_config_guard(tmp_path: object, model: str | None, denied: bool) -> None:
    import json
    from pathlib import Path

    from hooksdata import dispatch, read_log, state_folder
    from hooksdata import hooks as run_hook

    home = Path(str(tmp_path))
    state_folder(home).mkdir(parents=True, mode=0o700)
    agents = home / "agents.yaml"
    agents.write_text("broken: [")
    agents.chmod(0o600)
    event = dispatch(model, subagent_type="fork")
    code, output, _ = run_hook("guard", "--agents", str(agents), home=home, stdin=event)
    assert code == 0
    data = json.loads(output)["hookSpecificOutput"]
    assert (data.get("permissionDecision") == "deny") is denied
    if denied:
        assert read_log(home)[-1]["rules"] == ["approval-unavailable"]
    else:
        assert "SAFO routing guard degraded" in output


def test_timeout_guard_denies_opus(tmp_path: object, monkeypatch: pytest.MonkeyPatch) -> None:
    import json
    from pathlib import Path

    from hooksdata import dispatch
    from hooksdata import hooks as run_hook
    from safo.modes import hooks as mode_hooks

    def timeout(*args: object) -> None:
        raise TimeoutError

    monkeypatch.setattr(mode_hooks, "load_config", timeout)
    home = Path(str(tmp_path))
    code, output, _ = run_hook("guard", "--agents", str(home / "agents.yaml"), home=home, stdin=dispatch("opus"))
    assert code == 0
    assert json.loads(output)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_policy_model_and_guard_evaluation_error(tmp_path: object, monkeypatch: pytest.MonkeyPatch) -> None:
    import json
    from pathlib import Path

    from hooksdata import agents_file, dispatch
    from hooksdata import hooks as run_hook
    from safo.modes import hooks as mode_hooks

    monkeypatch.setattr(hooks, "approval_policy", lambda: ("key", frozenset({"sonnet"})))
    assert mode_hooks.approval_may_be_required({"model": "sonnet"}, None)

    def broken(*args: object, **kwargs: object) -> None:
        raise RuntimeError("private detail")

    monkeypatch.setattr(mode_hooks, "check_dispatch", broken)
    home = Path(str(tmp_path))
    agents = agents_file(home / "agents.yaml")
    code, output, _ = run_hook("guard", "--agents", str(agents), home=home, stdin=dispatch("sonnet"))
    assert code == 0
    assert json.loads(output)["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "private detail" not in output


@pytest.mark.parametrize(
    "model,expected",
    [
        ("sonnet", True),
        ("haiku", True),
        ("SONNET", True),
        ("claude-sonnet-5-5", True),
        ("claude-haiku-5-5", True),
        ("claude-sonnet-4-5-20250929", True),
        ("sonnet ", True),
        ("claude-sonnetevil", False),
        ("claude-haikuevil", False),
        ("claude-sonnet-opus", False),
        ("claude-sonnet-5-5-opus", False),
        ("claude-sonnet-", False),
        ("claude-sonnet", False),
        ("sonnet-evil", False),
        ("claude-s\u043ennet-5-5", False),
        ("claude-ha\u0456ku-5-5", False),
        ("claude-sonnet-\u0665-5", False),
        ("\u017fonnet", False),
        ("", False),
        (None, False),
        (5, False),
    ],
)
def test_clearly_ungated(model: object, expected: bool) -> None:
    assert hooks.is_clearly_ungated(model) is expected


@pytest.mark.parametrize("mode", ["warn", "block"])
@pytest.mark.parametrize("method", ["key", "token"])
@pytest.mark.parametrize(
    "event,ungated",
    [
        ({}, False),
        ({"subagent_type": "general-purpose"}, False),
        ({"subagent_type": "fork"}, False),
        ({"model": "inherit"}, False),
        ({"model": "invented"}, False),
        ({"model": "claude-sonnetevil"}, False),
        ({"model": "claude-haikuevil"}, False),
        ({"model": "claude-sonnet-opus"}, False),
        ({"model": "claude-sonnet-5-5-opus"}, False),
        ({"model": "claude-haiku-5-5-opus"}, False),
        ({"model": "claude-opus-sonnet"}, False),
        ({"model": "claude-opus-5-5"}, False),
        ({"model": "opus"}, False),
        ({"model": "sonnet"}, True),
        ({"model": "haiku"}, True),
    ],
)
def test_potentially_gated_matrix(
    mode: str, method: str, event: dict[str, str], ungated: bool, monkeypatch: pytest.MonkeyPatch, tmp_path: object
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "_consume_key_approval", lambda *args: (None, False))
    doc = agents_with()
    doc = replace(doc, hooks=replace(doc.hooks, approval_method=method))
    verdict = hooks.check_dispatch(
        doc, {**event, "prompt": "local-llm: n/a - code implementation"}, False, data_class="public"
    )
    known_gated = event.get("model") in ("opus", "claude-opus-5-5")
    expected = "allow" if ungated else ("warn" if known_gated and method == "token" and mode == "warn" else "deny")
    assert hooks.decide(verdict, mode) == expected
    if method == "key" and not ungated and not known_gated:
        assert "a model that may be gated needs an explicit model and a key approval" in verdict.reasons
        assert not list(Path(str(tmp_path)).rglob("challenge*"))


@pytest.mark.parametrize("tool", ["Agent", "Task"])
@pytest.mark.parametrize("mode", ["warn", "block"])
@pytest.mark.parametrize(
    "model",
    [
        "claude-sonnetevil",
        "claude-haikuevil",
        "claude-sonnet-opus",
        "claude-sonnet-5-5-opus",
        "claude-haiku-5-5-opus",
        "claude-opus-sonnet",
    ],
)
def test_near_prefix_guard_event(
    tool: str, mode: str, model: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json

    from hooksdata import dispatch
    from hooksdata import hooks as run_hook
    from safo.modes import hooks as mode_hooks

    doc = agents_with()
    doc = replace(doc, hooks=replace(doc.hooks, approval_method="key"))
    monkeypatch.setattr(mode_hooks, "load_agents_for", lambda *args: doc)
    monkeypatch.setattr(mode_hooks, "read_mode_bounded", lambda *args: (mode, "ok"))
    monkeypatch.setattr(mode_hooks, "bounded_reprobe", lambda *args: (None, False))
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    event = json.loads(dispatch(model))
    event["tool_name"] = tool
    _, output, _ = run_hook("guard", home=tmp_path, stdin=json.dumps(event))
    assert json.loads(output)["hookSpecificOutput"]["permissionDecision"] == "deny"


@pytest.mark.parametrize(
    "event,expected_rules,expected_reason,warn_decision",
    [
        ({}, (hooks.NO_MODEL,), "no explicit `model` (name a known agent or model from agents.yaml)", "deny"),
        ({"model": "invented"}, (hooks.UNKNOWN_MODEL,), "unknown-model:", "deny"),
        ({"model": "opus"}, (hooks.APPROVAL,), "with his reason, only once he has said yes", "warn"),
    ],
)
def test_token_mode_preserves_original_rules(
    event: dict[str, str],
    expected_rules: tuple[str, ...],
    expected_reason: str,
    warn_decision: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    doc = agents_with()
    doc = replace(doc, hooks=replace(doc.hooks, approval_method="token"))
    verdict = hooks.check_dispatch(doc, event, False, data_class="public")
    assert verdict.rules == expected_rules
    assert expected_reason in " ".join(verdict.reasons)
    assert hooks.decide(verdict, "warn") == warn_decision
    assert hooks.decide(verdict, "block") == "deny"


def test_store_lock_contention_is_bounded(tmp_path: Path) -> None:
    import fcntl
    import os
    import threading

    store = keyapproval.Store(tmp_path, tmp_path / "signers", tmp_path / "revoked")
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    fcntl.flock(fd, fcntl.LOCK_EX)
    result: list[object] = []

    def attempt() -> None:
        try:
            keyapproval.Store(tmp_path, tmp_path / "signers", tmp_path / "revoked")
        except Exception as exc:
            result.append(exc)

    thread = threading.Thread(target=attempt, daemon=True)
    thread.start()
    thread.join(3)
    blocked = thread.is_alive()
    os.close(fd)
    thread.join(3)
    assert not blocked
    assert len(result) == 1 and isinstance(result[0], keyapproval.StoreUnavailable)
    with store._directory():
        pass


@pytest.mark.parametrize(
    "count,floor,denied", [(0, "none", False), (1, "none", True), (0, "key", True), (0, "invalid", True)]
)
def test_failsafe_missing_defaults(
    tmp_path: Path, count: int, floor: str, denied: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: count)
    monkeypatch.setattr(hooks, "approval_policy", lambda: (floor, frozenset()))
    assert guard_defaults.oversize_gate(b"", {"HOME": str(tmp_path)}) is denied


@pytest.mark.parametrize(
    "filename,variable", [("agents.yaml", "SAFO_AGENTS"), ("agents.local.yaml", "SAFO_AGENTS_LOCAL")]
)
@pytest.mark.parametrize(
    "case", ["oversize", "unreadable", "invalid", "ambiguous", "explicit-missing", "key", "at-limit"]
)
def test_failsafe_agents_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, filename: str, variable: str, case: str
) -> None:
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    env = {"HOME": str(tmp_path)}
    path = tmp_path / ".config" / "safo" / filename
    path.parent.mkdir(parents=True, exist_ok=True)
    if case == "explicit-missing":
        env[variable] = str(path)
    elif case == "unreadable":
        path.mkdir()
    elif case == "invalid":
        path.write_text("hooks: [")
    elif case == "ambiguous":
        path.write_text("hooks: {approval_method: null}")
    elif case == "key":
        path.write_text("hooks: {approval_method: key}")
    else:
        path.write_bytes(b"hooks: {approval_method: token}".ljust(65_537 if case == "oversize" else 65_536))
    assert guard_defaults.oversize_gate(b"", env) is (case != "at-limit")


@pytest.mark.parametrize(
    "tool,method,floor,expected",
    [
        (b'"tool_name":"Agent"', "key", "none", True),
        (b'"tool_name":"Task"', "key", "none", True),
        (b'"other":"Agent"', "key", "none", True),
        (b'"tool_name":"Bash"', "key", "none", True),
        (b'"tool_name":"Agent"', "token", "none", False),
        (b'"tool_name":"Agent"', "token", "invalid", True),
        (b'"tool_name":"Bash"', "token", "token", False),
    ],
)
def test_oversize_gate(tool: bytes, method: str, floor: str, expected: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    from safo.modes import hooks as mode_hooks

    doc = agents_with()
    from safo.agentsfile import RepoSetting

    doc = replace(
        doc,
        hooks=replace(doc.hooks, approval_method=method),
        repos=(RepoSetting("test/public", "development", data_class="public", listed=True),),
    )
    monkeypatch.setattr(mode_hooks, "load_agents_for", lambda *args: doc)
    monkeypatch.setattr(mode_hooks, "read_bound_repo", lambda *args: "test/public")
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 1 if method == "key" else 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: (floor, frozenset()))
    assert mode_hooks.oversize_gate(b"{" + tool, {"HOME": "/"}) is expected


@pytest.mark.parametrize(
    "tool,method,floor,denied",
    [
        ("Agent", "key", "none", True),
        ("Task", "key", "none", True),
        (None, "key", "none", True),
        ("Bash", "key", "none", True),
        ("Agent", "token", "none", False),
        ("Agent", "token", "invalid", True),
    ],
)
def test_oversize_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tool: str | None, method: str, floor: str, denied: bool
) -> None:
    import json

    from hooksdata import hooks as run_hook
    from safo.bounded import MAX_BYTES
    from safo.modes import hooks as mode_hooks

    doc = agents_with()
    from safo.agentsfile import RepoSetting

    doc = replace(
        doc,
        hooks=replace(doc.hooks, approval_method=method),
        repos=(RepoSetting("test/public", "development", data_class="public", listed=True),),
    )
    monkeypatch.setattr(mode_hooks, "load_agents_for", lambda *args: doc)
    monkeypatch.setattr(mode_hooks, "read_bound_repo", lambda *args: "test/public")
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 1 if method == "key" else 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: (floor, frozenset()))
    event = json.dumps({**({"tool_name": tool} if tool else {}), "padding": "x" * (MAX_BYTES + 1)})
    code, output, _ = run_hook("guard", home=tmp_path, stdin=event)
    assert code == 0
    assert (json.loads(output)["hookSpecificOutput"].get("permissionDecision") == "deny") is denied


@pytest.mark.parametrize("method", ["key", "token"])
@pytest.mark.parametrize("tool", ["Agent", "Task", "Bash", "unknown"])
@pytest.mark.parametrize(
    "malformation",
    ["missing_session", "wrong_session", "list_input", "string_input", "number_model", "duplicate", "deep"],
)
def test_malformed_event_failsafe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, method: str, tool: str, malformation: str
) -> None:
    import json

    from hooksdata import hooks as run_hook
    from safo.modes import hooks as mode_hooks

    doc = agents_with()
    from safo.agentsfile import RepoSetting

    doc = replace(
        doc,
        hooks=replace(doc.hooks, approval_method=method),
        repos=(RepoSetting("test/public", "development", data_class="public", listed=True),),
    )
    monkeypatch.setattr(mode_hooks, "load_agents_for", lambda *args: doc)
    monkeypatch.setattr(mode_hooks, "read_bound_repo", lambda *args: "test/public")
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 1 if method == "key" else 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    event: dict[str, object] = {
        "tool_name": tool,
        "hook_event_name": "PreToolUse",
        "session_id": "session",
        "tool_input": {"model": "opus"},
    }
    if malformation == "missing_session":
        del event["session_id"]
    elif malformation == "wrong_session":
        event["session_id"] = 3
    elif malformation == "list_input":
        event["tool_input"] = []
    elif malformation == "string_input":
        event["tool_input"] = "bad"
    elif malformation == "number_model":
        event["tool_input"] = {"model": 3}
    if tool == "unknown":
        del event["tool_name"]
    raw = json.dumps(event)
    if malformation == "duplicate":
        raw = raw[:-1] + ', "duplicate": 1, "duplicate": 2}'
    elif malformation == "deep":
        raw = raw[:-1] + ', "nested": ' + "[" * 100 + "0" + "]" * 100 + "}"
    _, output, _ = run_hook("guard", home=tmp_path, stdin=raw)
    denied = json.loads(output)["hookSpecificOutput"].get("permissionDecision") == "deny"
    if method == "token" and malformation != "number_model":
        monkeypatch.setattr(mode_hooks, "failsafe_deny", lambda *args, **kwargs: None)
        _, baseline, _ = run_hook("guard", home=tmp_path, stdin=raw)
        assert output == baseline
    if malformation != "number_model" or tool in ("Agent", "Task"):
        assert denied is (method == "key")


@pytest.mark.parametrize("floor,count,denied", [("none", 1, True), ("none", 0, False), ("key", 0, True)])
@pytest.mark.parametrize(
    "raw", [b'{"tool_name":"Bash", "padding":"' + b"x" * 4100 + b'", "tool_name":"Agent"}', b'{"tool_name":"Bash",']
)
def test_parse_failure_bash_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, floor: str, count: int, denied: bool, raw: bytes
) -> None:
    import json

    from hooksdata import hooks as run_hook

    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: count)
    monkeypatch.setattr(hooks, "approval_policy", lambda: (floor, frozenset()))
    _, output, _ = run_hook("guard", home=tmp_path, stdin=raw.decode())
    assert (json.loads(output)["hookSpecificOutput"].get("permissionDecision") == "deny") is denied


def test_config_controls_opus_and_policy_can_add_it(monkeypatch: pytest.MonkeyPatch) -> None:
    doc = agents_with()
    doc = replace(
        doc,
        agents=tuple(
            replace(agent, approval_required=False) if agent.model == "opus" else agent for agent in doc.agents
        ),
        hooks=replace(doc.hooks, approval_method="key"),
    )
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    monkeypatch.setattr(hooks, "_consume_key_approval", lambda *args: (None, False))
    event = {"model": "opus", "prompt": "local-llm: n/a - code implementation"}
    assert not hooks.potentially_gated(event, doc, ("none", frozenset()))
    assert hooks.decide(hooks.check_dispatch(doc, event, False, data_class="public"), "block") == "allow"
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("key", frozenset({"opus"})))
    assert hooks.potentially_gated(event, doc, ("key", frozenset({"opus"})))
    assert hooks.decide(hooks.check_dispatch(doc, event, False, data_class="public"), "block") == "deny"


def test_stalled_approval_check_denies_within_budget(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import json
    import time

    from hooksdata import agents_file, dispatch, set_probe
    from hooksdata import hooks as run_hook
    from safo.modes import hooks as mode_hooks

    called: list[bool] = []

    def stalled(*args: object, **kwargs: object) -> object:
        called.append(True)
        time.sleep(4)
        return None

    monkeypatch.setattr(mode_hooks, "check_dispatch", stalled)
    monkeypatch.setattr(mode_hooks, "GUARD_TIMEOUT_SECONDS", 4.0)
    agents = agents_file(tmp_path / "agents.yaml")
    set_probe(tmp_path, agents=agents)
    monkeypatch.setattr(mode_hooks, "load_config", lambda *_args: agents_with())
    started = time.monotonic()
    code, output, _ = run_hook("guard", "--agents", str(agents), home=tmp_path, stdin=dispatch("opus"))
    assert time.monotonic() - started < 3
    assert called
    assert code == 0
    assert json.loads(output)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_failed_decision_delivery_blocks_only_potential_dispatches(monkeypatch: pytest.MonkeyPatch) -> None:
    import argparse
    import datetime as dt
    import io
    import json

    from safo.context import LocalContext
    from safo.modes import hooks as guard

    class Broken(io.StringIO):
        def write(self, value: str) -> int:
            raise BrokenPipeError

    for tool, expected in (("Agent", 2), ("Task", 2), ("Bash", 0), ("", 2)):
        err = io.StringIO()
        ctx = LocalContext(Broken(), {}, dt.datetime.now(dt.UTC), err=err)

        def decide(ctx: LocalContext, args: argparse.Namespace, begun: float, run: guard.Run, tool: str = tool) -> None:
            run.raw_prefix = json.dumps({"tool_name": tool}).encode()
            run.parsed_non_agent = tool == "Bash"
            guard.emit(ctx, run, {"hookSpecificOutput": {"permissionDecision": "allow" if tool == "Bash" else "deny"}})

        monkeypatch.setattr(guard, "guard", decide)
        assert guard.run_guard(ctx, argparse.Namespace()) == expected
        assert err.getvalue() == ("safo guard: decision could not be written, blocked\n" if expected == 2 else "")


def test_watchdog_failed_delivery_exits_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    import datetime as dt
    import io
    import threading
    import time

    from safo.context import LocalContext
    from safo.modes import hooks as guard

    class Broken(io.StringIO):
        def write(self, value: str) -> int:
            raise BrokenPipeError

    exits: list[int] = []
    finished = threading.Event()
    err = io.StringIO()
    ctx = LocalContext(Broken(), {}, dt.datetime.now(dt.UTC), err=err)
    run = guard.Run(decide_by=time.monotonic() + 0.2, raw_prefix=b'{"tool_name":"Agent"}')

    def stop(code: int) -> None:
        exits.append(code)
        finished.set()

    monkeypatch.setattr(guard, "hard_exit", stop)
    guard.start_watchdog(ctx, run, time.monotonic())
    assert finished.wait(0.8)
    assert exits == [2]
    assert err.getvalue() == "safo guard: decision could not be written, blocked\n"


def test_undelivered_computed_bash_denial_blocks() -> None:
    from safo.modes import hooks as guard

    run = guard.Run(failed=True, deny=True, raw_prefix=b'{"tool_name":"Bash"}')
    assert guard.exit_code(run) == guard.EXIT_BLOCK


def test_watchdog_loses_emission_race(monkeypatch: pytest.MonkeyPatch) -> None:
    import datetime as dt
    import io
    import threading
    import time

    from safo.context import LocalContext
    from safo.modes import hooks as guard

    out, err = io.StringIO(), io.StringIO()
    ctx = LocalContext(out, {}, dt.datetime.now(dt.UTC), err=err)
    run = guard.Run(decide_by=time.monotonic() + 0.2, raw_prefix=b"{}")
    finished = threading.Event()
    exits: list[int] = []

    def claim(run: guard.Run) -> bool:
        run.attempted = True
        return True

    monkeypatch.setattr(guard, "watchdog_potential", claim)
    monkeypatch.setattr(guard, "hard_exit", exits.append)
    original_emit = guard.emit

    def emit(*args: object, **kwargs: object) -> object:
        try:
            return original_emit(*args, **kwargs)  # type: ignore[arg-type]
        finally:
            finished.set()

    monkeypatch.setattr(guard, "emit", emit)
    guard.start_watchdog(ctx, run, time.monotonic())
    assert finished.wait(0.8)
    # Join the watchdog so its post-emit exit path has completed.
    for thread in threading.enumerate():
        if thread.name == "safo-guard-watchdog":
            thread.join(0.8)
    assert exits == []
    assert out.getvalue() == err.getvalue() == ""


def test_watchdog_requires_complete_non_agent_event() -> None:
    from safo.modes import hooks as guard

    run = guard.Run(raw_prefix=b'{"tool_name":"Bash"}'.ljust(4096))
    assert guard.watchdog_potential(run)
    run.parsed_non_agent = True
    assert not guard.watchdog_potential(run)


@pytest.mark.parametrize("prefix", [b'{"tool_name":"Agent"}', b'{"tool_name":"Bash"}'.ljust(4096)])
def test_watchdog_delivered_exits_zero(monkeypatch: pytest.MonkeyPatch, prefix: bytes) -> None:
    import datetime as dt
    import io
    import threading
    import time

    from safo.context import LocalContext
    from safo.modes import hooks as guard

    out = io.StringIO()
    ctx = LocalContext(out, {}, dt.datetime.now(dt.UTC), err=io.StringIO())
    run = guard.Run(decide_by=time.monotonic() + 0.2, raw_prefix=prefix)
    finished = threading.Event()
    exits: list[int] = []

    def stop(code: int) -> None:
        exits.append(code)
        finished.set()

    monkeypatch.setattr(guard, "hard_exit", stop)
    guard.start_watchdog(ctx, run, time.monotonic())
    assert finished.wait(0.8)
    assert exits == [0]
    assert '"deny"' in out.getvalue()


def test_watchdog_switch_disables_starter(monkeypatch: pytest.MonkeyPatch) -> None:
    import datetime as dt
    import io
    import threading

    from safo.context import LocalContext
    from safo.modes import hooks as guard

    monkeypatch.setattr(guard, "WATCHDOG_ENABLED", False)
    monkeypatch.setattr(threading, "Thread", lambda **kwargs: pytest.fail("watchdog started"))
    guard.start_watchdog(LocalContext(io.StringIO(), {}, dt.datetime.now(dt.UTC)), guard.Run(), 0.0)


@pytest.fixture(autouse=True)
def _isolate_guard_watchdog(monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest) -> None:
    from safo.modes import hooks as guard_mode

    monkeypatch.setattr(guard_mode, "WATCHDOG_ENABLED", "watchdog" in request.node.name)


def test_ungated_token_does_not_record_approval_method() -> None:
    verdict = hooks.check_dispatch(agents_with(), {"model": "sonnet", "prompt": "OPUS-APPROVED"}, False)
    assert "method" not in hooks.log_record("2026-01-01T00:00:00", "allow", "block", verdict, False)


def test_malformed_event_with_configured_key_and_no_enrollment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import json

    from hooksdata import agents_file
    from hooksdata import hooks as run_hook

    path = agents_file(tmp_path / "agents.yaml")
    content = path.read_text()
    path.write_text(content.replace("hooks:\n", "hooks:\n  approval_method: key\n"))
    assert "approval_method: key" in path.read_text()
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    _, output, _ = run_hook("guard", "--agents", str(path), home=tmp_path, stdin='{"tool_name":"Agent",')
    assert json.loads(output)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_configured_key_imports_precede_bounded_read(monkeypatch: pytest.MonkeyPatch) -> None:
    import builtins

    imported: set[str] = set()
    original_import = builtins.__import__

    def track_import(name: str, *args: object, **kwargs: object) -> object:
        imported.add(name)
        return original_import(name, *args, **kwargs)  # type: ignore[arg-type]

    observed: list[tuple[set[str], float]] = []

    def bounded(work: object, timeout: float) -> tuple[bool, bool]:
        observed.append((imported.copy(), timeout))
        return True, False

    monkeypatch.setattr(builtins, "__import__", track_import)
    monkeypatch.setattr(guard_defaults, "run_bounded", bounded)
    assert guard_defaults.failsafe_configured_key({}) is False
    assert observed and {"yaml", "safo.agentsfile", "safo.localfiles", "safo.schema"} <= observed[0][0]
    assert observed[0][1] == 2.0


def test_configured_key_read_timeout_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(guard_defaults, "run_bounded", lambda *args, **kwargs: (False, None))
    assert guard_defaults.failsafe_configured_key({}) is True


def test_malformed_event_config_read_timeout_denies(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import json
    from typing import Any

    from hooksdata import agents_file
    from hooksdata import hooks as run_hook

    path = agents_file(tmp_path / "agents.yaml")
    path.write_text(path.read_text().replace("hooks:\n", "hooks:\n  approval_method: token\n"))
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("none", frozenset()))
    original = guard_defaults.run_bounded

    def timeout_config(*args: Any, **kwargs: Any) -> Any:
        if len(args) == 2:
            return False, None
        return original(*args, **kwargs)

    monkeypatch.setattr(guard_defaults, "run_bounded", timeout_config)
    _, output, _ = run_hook("guard", "--agents", str(path), home=tmp_path, stdin='{"tool_name":"Agent",')
    assert json.loads(output)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_real_approval_paths_are_guarded() -> None:
    with pytest.raises(AssertionError, match="model-allowed-signers"):
        Path("/etc/safo/model-allowed-signers").stat()


def test_signing_guard_blocks_real_key_and_allows_temporary_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os
    import pwd
    import subprocess

    from safo import geminisign

    fake = tmp_path / "ssh-keygen"
    fake.write_text("#!/bin/sh\nprintf '%s\\n' '-----BEGIN SSH SIGNATURE-----'\n")
    fake.chmod(0o755)
    monkeypatch.setattr(geminisign, "ssh_keygen", lambda: str(fake))
    key = tmp_path / "key"
    real_key = str(Path(pwd.getpwuid(os.getuid()).pw_dir) / ".ssh" / "safo-model-approval")
    assert isinstance(subprocess.Popen, type)
    with pytest.raises(AssertionError, match="real approval path accessed"):
        geminisign.sign(real_key, b"test", geminisign.MODEL_APPROVAL_NAMESPACE, {})
    assert geminisign.sign(str(key), b"test", geminisign.MODEL_APPROVAL_NAMESPACE, {}).startswith(
        "-----BEGIN SSH SIGNATURE-----"
    )


@pytest.mark.parametrize("error", [TimeoutError, OSError])
@pytest.mark.parametrize("policy", ["floor", "enrolled", "configured"])
def test_failsafe_unparsed_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: type[Exception], policy: str
) -> None:
    import json

    from hooksdata import hooks as run_hook

    def fail_parse(raw: bytes) -> None:
        raise error

    monkeypatch.setattr(guard_defaults, "loads", fail_parse)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("key" if policy == "floor" else "none", frozenset()))
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: int(policy == "enrolled"))
    monkeypatch.setattr(guard_defaults, "failsafe_configured_key", lambda env: policy == "configured")
    event = '{"tool_name":"Bash",' + " " * 4096 + '"tool_name":"Agent"}'
    code, out, _ = run_hook("guard", home=tmp_path, stdin=event)
    assert code == 0
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"


@pytest.mark.parametrize("failure", [guard_defaults.ApprovalUnavailable, TimeoutError])
@pytest.mark.parametrize("stage", ["log_record", "guard_output", "decode"])
def test_approval_unavailable_failsafe_preparation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: type[Exception], stage: str
) -> None:
    from hooksdata import hooks as run_hook

    def unavailable(*args: object) -> None:
        raise failure

    def broken(*args: object) -> None:
        raise RuntimeError

    monkeypatch.setattr(guard_defaults, "guard", unavailable)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("key", frozenset()))
    monkeypatch.setattr(hooks, "enrolled_key_count", lambda: 0)
    if stage == "decode":
        monkeypatch.setattr(guard_defaults, "guard_output", lambda *args: "{")
    else:
        monkeypatch.setattr(guard_defaults, stage, broken)
    code, out, _ = run_hook("guard", home=tmp_path)
    assert code == 2
    assert out == ""


def test_failsafe_parsed_bash_timeout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import json

    from hooksdata import hooks as run_hook

    def timeout(*args: object) -> None:
        raise TimeoutError

    monkeypatch.setattr(guard_defaults, "shell_vendor_check", timeout)
    monkeypatch.setattr(hooks, "approval_policy", lambda: ("key", frozenset()))
    code, out, _ = run_hook("guard", home=tmp_path, stdin='{"tool_name":"Bash","tool_input":{"command":"true"}}')
    decision = json.loads(out)["hookSpecificOutput"]
    assert code == 0 and "timeout" in decision["additionalContext"]
    assert "permissionDecision" not in decision
