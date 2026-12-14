# SPDX-License-Identifier: Apache-2.0
"""#1084 round 7: a one-shot (paid-use) exemption needs a fresh key touch at the moment it is used, asked for by the
guard itself, in process, and checked at once. No signature or token is ever written to disk, so there is nothing to
copy, restore or replay, and no used-entries list is read or trusted.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from geminidata import fake_sk_armor, fake_sk_key
from safo import exempt_touch, exemptions, gemini, geminisign
from safo.modes import approve, exempt
from test_exemptions_1084 import (
    PAID_BRIEF,
    TODAY,
    Toucher,
    armor_for,
    make,
    paid_entry,
    run_apply,
    stand_in_verify,
    verdict,
    write,
)

REAL_VERIFY = geminisign.verify  # the fixture below replaces it by name for each test


@pytest.fixture(autouse=True)
def _verifier(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(geminisign, "verify", stand_in_verify)


def test_a_paid_rule_without_a_touch_is_not_exempted(tmp_path: Path) -> None:
    path = write(tmp_path / "e.yaml", [paid_entry()])
    out = run_apply(path, verdict("gemini-paid"), PAID_BRIEF)  # no way to ask: no toucher
    assert out.exempted == () and out.verdict.rules == ("gemini-paid",)
    assert out.notices[-1][1] == "exemption-ignored" and "key touch" in out.notices[-1][0]


@pytest.mark.parametrize("rule", exemptions.DIGEST_ONLY)
def test_a_touch_at_use_exempts_this_dispatch_and_every_use_asks_again(tmp_path: Path, rule: str) -> None:
    entry = paid_entry(rule)
    path = write(tmp_path / "e.yaml", [entry])
    touch = Toucher()
    assert run_apply(path, verdict(rule), PAID_BRIEF, touch=touch).exempted == (rule,)
    assert len(touch.calls) == 1
    assert run_apply(path, verdict(rule), PAID_BRIEF, touch=touch).exempted == (rule,)
    assert len(touch.calls) == 2  # nothing remembers the first touch
    nonces = {json.loads(payload)["nonce"] for payload, _, _ in touch.calls}
    assert len(nonces) == 2  # a fresh nonce each time


def test_the_touch_signs_the_rule_scope_entry_request_nonce_and_time(tmp_path: Path) -> None:
    entry = paid_entry()
    path = write(tmp_path / "e.yaml", [entry])
    touch = Toucher()
    now = dt.datetime(2026, 12, 13, 12, 0, 0, tzinfo=dt.UTC)
    run_apply(path, verdict("gemini-paid"), PAID_BRIEF, touch=touch, now=now)
    payload, label, timeout = touch.calls[0]
    signed = json.loads(payload)
    assert signed["purpose"] == exemptions.USE_PURPOSE and signed["rule"] == "gemini-paid"
    assert signed["value"] == entry.value and signed["entry"] == entry.ident
    assert signed["request"] == exemptions.brief_digest(PAID_BRIEF) and len(signed["nonce"]) == 32
    assert signed["issued"] == int(now.timestamp())
    rest = {k: signed[k] for k in signed if k not in ("version", "purpose")}
    assert payload == exemptions.use_payload(**rest)
    order = [label.index(word) for word in ("gemini-paid", "digest", entry.value[:20], entry.short)]
    assert order == sorted(order) and entry.value[:12] in label and 0 < timeout <= exemptions.TOUCH_SECONDS


@pytest.mark.parametrize("answer", ["decline", "raise"])
def test_a_cancelled_or_failed_touch_leaves_the_rule_denied_with_a_message(tmp_path: Path, answer: str) -> None:
    path = write(tmp_path / "e.yaml", [paid_entry()])
    out = run_apply(path, verdict("gemini-paid"), PAID_BRIEF, touch=Toucher(answer))
    assert out.exempted == () and out.verdict.rules == ("gemini-paid",)
    assert "key touch" in out.notices[-1][0]


@pytest.mark.parametrize(
    "bad",
    [
        lambda payload: "SIG-forged",  # not signed by an enrolled key
        lambda payload: armor_for(payload + " "),  # a signature over some other text
        lambda payload: "",
        lambda payload: 7,
    ],
)
def test_a_signature_that_does_not_cover_this_exact_payload_is_refused(tmp_path: Path, bad: Any) -> None:
    path = write(tmp_path / "e.yaml", [paid_entry()])
    calls: list[str] = []

    def touch(payload: str, label: str, timeout: float) -> Any:
        calls.append(payload)
        return bad(payload)

    out = run_apply(path, verdict("gemini-paid"), PAID_BRIEF, touch=touch)
    assert out.exempted == () and len(calls) == 1


def test_a_signature_from_an_earlier_touch_cannot_be_replayed_for_a_later_use(tmp_path: Path) -> None:
    path = write(tmp_path / "e.yaml", [paid_entry()])
    first = Toucher()
    run_apply(path, verdict("gemini-paid"), PAID_BRIEF, touch=first)
    old = armor_for(first.calls[0][0])
    out = run_apply(path, verdict("gemini-paid"), PAID_BRIEF, touch=lambda payload, label, timeout: old)
    assert out.exempted == ()  # a new nonce means the old signature covers other text


def test_nothing_about_a_use_is_written_to_disk(tmp_path: Path) -> None:
    path = write(tmp_path / "e.yaml", [paid_entry()])
    run_apply(path, verdict("gemini-paid"), PAID_BRIEF, touch=Toucher())  # the lock file appears on the first run
    before = sorted(p.name for p in tmp_path.iterdir())
    state = exemptions.state_path(path).read_bytes()
    run_apply(path, verdict("gemini-paid"), PAID_BRIEF, touch=Toucher())
    assert sorted(p.name for p in tmp_path.iterdir()) == before and exemptions.state_path(path).read_bytes() == state


def test_clearing_or_rewriting_the_state_file_cannot_replay_a_use(tmp_path: Path) -> None:
    path = write(tmp_path / "e.yaml", [paid_entry()])
    run_apply(path, verdict("gemini-paid"), PAID_BRIEF, touch=Toucher())
    state = exemptions.state_path(path)
    state.write_text(json.dumps({"version": 1, "generation": 0, "consumed": []}))
    state.chmod(0o600)
    assert run_apply(path, verdict("gemini-paid"), PAID_BRIEF).exempted == ()  # the old shape is not read
    state.write_text(json.dumps({"version": 1, "generation": 1, "used": [["a" * 32, 1]]}))
    assert run_apply(path, verdict("gemini-paid"), PAID_BRIEF, touch=Toucher()).exempted == ()


def test_a_touch_for_one_request_never_covers_another(tmp_path: Path) -> None:
    path = write(tmp_path / "e.yaml", [paid_entry()])
    touch = Toucher()
    out = run_apply(path, verdict("gemini-paid"), PAID_BRIEF + " changed", touch=touch)
    assert out.exempted == () and touch.calls == []  # the entry does not match, so nobody is bothered
    out = run_apply(path, verdict("gemini-paid"), PAID_BRIEF, touch=touch, model="opus")
    assert out.exempted == () and touch.calls == []


def test_no_touch_is_asked_for_when_nothing_would_be_exempted(tmp_path: Path) -> None:
    touch = Toucher()
    path = write(tmp_path / "e.yaml", [paid_entry()])
    assert run_apply(path, verdict("gemini-paid", "no-issue"), PAID_BRIEF, touch=touch).exempted == ()
    bad = write(tmp_path / "b.yaml", [paid_entry()], signed=False)
    assert run_apply(bad, verdict("gemini-paid"), PAID_BRIEF, touch=touch).exempted == ()
    rolled = write(tmp_path / "r.yaml", [paid_entry()], pinned=5)
    assert run_apply(rolled, verdict("gemini-paid"), PAID_BRIEF, touch=touch).exempted == ()
    gated = verdict("gemini-paid", gate_block_deny=True)
    assert run_apply(path, gated, PAID_BRIEF, touch=touch).exempted == ()
    assert touch.calls == []  # a dispatch that is denied anyway never bothers the owner


def test_two_paid_rules_need_two_touches_and_a_refused_second_exempts_neither(tmp_path: Path) -> None:
    entries = [paid_entry(rule, nonce=f"{n:032x}") for n, rule in enumerate(exemptions.DIGEST_ONLY)]
    path = write(tmp_path / "e.yaml", entries)
    touch = Toucher()
    both = run_apply(path, verdict(*exemptions.DIGEST_ONLY), PAID_BRIEF, touch=touch)
    assert both.exempted == exemptions.DIGEST_ONLY and len(touch.calls) == 2
    answers = iter(["sign", "decline"])

    def second_declines(payload: str, label: str, timeout: float) -> str | None:
        return armor_for(payload) if next(answers) == "sign" else None

    out = run_apply(path, verdict(*exemptions.DIGEST_ONLY), PAID_BRIEF, touch=second_declines)
    assert out.exempted == () and out.verdict.rules == exemptions.DIGEST_ONLY


def test_the_prompt_is_bounded_well_inside_the_hook_budget(tmp_path: Path) -> None:
    assert exemptions.TOUCH_SECONDS <= 5.0 and exemptions.TOUCH_MIN_SECONDS >= 1.0
    path = write(tmp_path / "e.yaml", [paid_entry()])
    touch = Toucher()
    run_apply(path, verdict("gemini-paid"), PAID_BRIEF, touch=touch, deadline=time.monotonic() + 60)
    assert touch.calls[0][2] == exemptions.TOUCH_SECONDS  # never longer than the cap
    short = Toucher()
    soon = time.monotonic() + 3.0
    run_apply(path, verdict("gemini-paid"), PAID_BRIEF, touch=short, deadline=soon)
    assert 2.0 <= short.calls[0][2] <= 2.5  # what is left of the budget less the margin
    none = Toucher()
    late = time.monotonic() + exemptions.TOUCH_MIN_SECONDS
    out = run_apply(path, verdict("gemini-paid"), PAID_BRIEF, touch=none, deadline=late)
    assert out.exempted == () and none.calls == []  # too little time to ask: denied, not hung


def test_time_limited_entries_are_unchanged_and_need_no_touch(tmp_path: Path) -> None:
    path = write(tmp_path / "e.yaml", [make()])
    touch = Toucher()
    assert run_apply(path, verdict("no-issue"), touch=touch).exempted == ("no-issue",)
    assert run_apply(path, verdict("no-issue")).exempted == ("no-issue",) and touch.calls == []


def test_a_one_shot_entry_does_not_make_a_missing_state_file_fatal_at_the_first_generation(tmp_path: Path) -> None:
    path = write(tmp_path / "e.yaml", [paid_entry()], generation=1, state=False)
    assert not exemptions.needs_state(exemptions.load(path, TODAY), path)
    assert run_apply(path, verdict("gemini-paid"), PAID_BRIEF, touch=Toucher()).exempted == ("gemini-paid",)


def _runtime(tmp_path: Path) -> tuple[Any, Path]:
    run = tmp_path / "run"
    run.mkdir(mode=0o700, exist_ok=True)
    return SimpleNamespace(home=tmp_path, env={"HOME": str(tmp_path), "XDG_RUNTIME_DIR": str(run)}), run


def _one_key(monkeypatch: pytest.MonkeyPatch, *, terminal: bool = True) -> None:
    monkeypatch.setattr(approve, "_terminal_available", lambda: terminal)
    monkeypatch.setattr(approve, "_scan_candidates", lambda ctx, args: ([("/k1", "one", None)], []))


# -- the real key prompt ---------------------------------------------------------------------------------------------


def test_the_real_prompt_signs_with_the_first_working_enrolled_key_inside_its_time_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[Any] = []
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    keys = [("/k1", "one", None), ("/k2", "two", None)]
    monkeypatch.setattr(approve, "_scan_candidates", lambda ctx, args: (keys, []))

    def fake_sign(handle: str, payload: bytes, namespace: str, env: Any, **kw: Any) -> str:
        asked.append((handle, namespace, kw, dict(env)))
        if handle == "/k1":
            raise gemini.RefusedError("the key was not touched in time")
        return "SIG-ok"

    monkeypatch.setattr(geminisign, "sign", fake_sign)
    assert exempt_touch.sign(_runtime(tmp_path)[0], '{"a": 1}', "label", 4.0) == "SIG-ok"
    assert [a[0] for a in asked] == ["/k1", "/k2"] and asked[0][1] == geminisign.EXEMPT_USE_NAMESPACE
    assert 0 < asked[0][2]["timeout"] <= 4.0 and asked[1][2]["timeout"] <= asked[0][2]["timeout"]
    assert asked[0][3]["SSH_ASKPASS_REQUIRE"] == "never"  # a terminal is available: ssh-keygen asks on it


def test_the_real_prompt_gives_up_when_no_prompt_can_be_shown(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(approve, "_terminal_available", lambda: False)
    monkeypatch.setattr(approve, "_scan_candidates", lambda ctx, args: ([("/k1", "one", None)], []))
    monkeypatch.setattr(geminisign, "sign", lambda *a, **k: pytest.fail("signing was attempted with no prompt"))
    assert exempt_touch.sign(_runtime(tmp_path)[0], "{}", "label", 4.0) is None  # no display and no terminal


def test_the_real_prompt_gives_up_with_no_enrolled_key_or_when_every_key_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)

    def none(ctx: Any, args: Any) -> Any:
        raise approve.ConfigError("no key")

    monkeypatch.setattr(approve, "_scan_candidates", none)
    assert exempt_touch.sign(_runtime(tmp_path)[0], "{}", "label", 4.0) is None
    monkeypatch.setattr(approve, "_scan_candidates", lambda ctx, args: ([("/k1", "one", None)], []))

    def refuse(*a: Any, **k: Any) -> str:
        raise gemini.RefusedError("cancelled")

    monkeypatch.setattr(geminisign, "sign", refuse)
    assert exempt_touch.sign(_runtime(tmp_path)[0], "{}", "label", 4.0) is None


def test_ssh_keygen_is_killed_when_the_touch_time_runs_out(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    script = tmp_path / "slow-keygen"
    script.write_text("#!/bin/sh\nexec sleep 30\n")
    script.chmod(0o700)
    monkeypatch.setattr(geminisign, "ssh_keygen", lambda: str(script))
    began = time.monotonic()
    with pytest.raises(gemini.RefusedError):
        geminisign.sign("/k", b"x", geminisign.MODEL_APPROVAL_NAMESPACE, {"HOME": str(tmp_path)}, timeout=0.5)
    assert time.monotonic() - began < 5.0


def test_the_use_command_the_token_directory_and_the_nonce_record_are_gone() -> None:
    parser = argparse.ArgumentParser()
    exempt.add_arguments(parser)
    with pytest.raises(SystemExit):
        parser.parse_args(["use"])
    for name in ("use_dir", "find_use_token", "USE_TTL_SECONDS", "MAX_USED", "MAX_USE_FILES"):
        assert not hasattr(exemptions, name), name
    assert "exemptions.use" not in exemptions._PROTECTED_NAMES


# -- a namespace of its own, one prompt at a time, a plain first line ------------------------------------------------

BLOB = fake_sk_key()[0]
TRUST = geminisign.Trust(Path("/nonexistent/signers"), Path("/nonexistent/revoked"))
USE_NS = geminisign.EXEMPT_USE_NAMESPACE
OTHERS = (geminisign.MODEL_APPROVAL_NAMESPACE, geminisign.NAMESPACE)


def test_the_use_namespace_is_its_own() -> None:
    assert USE_NS == "safo-exemption-use-v1" and USE_NS not in (*OTHERS, geminisign.DRYRUN_NAMESPACE)


@pytest.mark.parametrize("other", OTHERS)
def test_a_signature_made_in_another_namespace_is_refused_as_a_use_touch(other: str) -> None:
    armor = fake_sk_armor(BLOB, 0x01, namespace=other)
    with pytest.raises(gemini.RefusedError, match="wrong namespace"):
        REAL_VERIFY(TRUST, b"{}", armor, namespace=USE_NS)
    assert exemptions.signature_ok("{}", armor, REAL_VERIFY, namespace=USE_NS) is False


@pytest.mark.parametrize("other", OTHERS)
def test_a_use_signature_is_refused_by_the_model_approval_and_manifest_verifiers(other: str) -> None:
    armor = fake_sk_armor(BLOB, 0x01, namespace=USE_NS)
    with pytest.raises(gemini.RefusedError, match="wrong namespace"):
        REAL_VERIFY(TRUST, b"{}", armor, namespace=other)
    entry = paid_entry()
    manifest = exemptions.Manifest(1, (entry.ident,))
    assert exemptions.signature_ok(manifest.payload(), armor, REAL_VERIFY) is False  # the manifest verifier
    assert exemptions.signature_ok(entry.payload(), armor, REAL_VERIFY) is False  # and the entry verifier


def test_the_use_namespace_is_accepted_by_the_verifier_up_to_the_roster() -> None:
    armor = fake_sk_armor(BLOB, 0x01, namespace=USE_NS)
    with pytest.raises(gemini.RefusedError) as failure:
        REAL_VERIFY(TRUST, b"{}", armor, namespace=USE_NS)
    assert "wrong namespace" not in str(failure.value) and "unknown verification namespace" not in str(failure.value)


def test_the_real_prompt_signs_in_the_use_namespace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []
    _one_key(monkeypatch)
    monkeypatch.setattr(geminisign, "sign", lambda handle, payload, ns, env, **kw: seen.append(ns) or "SIG")
    ctx, _ = _runtime(tmp_path)
    assert exempt_touch.sign(ctx, "{}", "label", 4.0) == "SIG" and seen == [USE_NS]


def test_a_second_prompt_is_refused_while_one_is_showing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ctx, run = _runtime(tmp_path)
    _one_key(monkeypatch)
    inner: list[int] = []

    def first_prompt(handle: str, payload: bytes, ns: str, env: Any, **kw: Any) -> str:
        with pytest.raises(exemptions.TouchRefused, match="already showing"):
            exempt_touch.sign(ctx, "{}", "label", 4.0)  # the second one, while the first is open
        inner.append(1)
        return "SIG"

    monkeypatch.setattr(geminisign, "sign", first_prompt)
    assert exempt_touch.sign(ctx, "{}", "label", 4.0) == "SIG" and inner == [1]
    assert exempt_touch.sign(ctx, "{}", "label", 4.0) == "SIG"  # the lock is released after each prompt
    assert (run / "safo-key-prompt.lock").exists()


def test_a_prompt_is_refused_when_a_lock_cannot_be_taken_safely(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _one_key(monkeypatch)
    monkeypatch.setattr(geminisign, "sign", lambda *a, **k: pytest.fail("signed without the lock"))
    ctx, run = _runtime(tmp_path)
    run.chmod(0o777)  # a runtime directory others can write to
    with pytest.raises(exemptions.TouchRefused):
        exempt_touch.sign(ctx, "{}", "label", 4.0)
    run.chmod(0o700)
    (run / "safo-key-prompt.lock").symlink_to(tmp_path / "elsewhere")  # a planted link
    with pytest.raises(exemptions.TouchRefused):
        exempt_touch.sign(ctx, "{}", "label", 4.0)
    with pytest.raises(exemptions.TouchRefused):
        exempt_touch.sign(SimpleNamespace(home=tmp_path, env={}), "{}", "label", 4.0)  # no runtime directory at all


def test_a_refused_prompt_is_a_denial_with_its_reason(tmp_path: Path) -> None:
    path = write(tmp_path / "e.yaml", [paid_entry()])

    def busy(payload: str, label: str, timeout: float) -> str:
        raise exemptions.TouchRefused("another SAFO key prompt is already showing")

    out = run_apply(path, verdict("gemini-paid"), PAID_BRIEF, touch=busy)
    assert out.exempted == () and "already showing" in out.notices[-1][0]


def test_the_prompt_says_plainly_it_is_an_exemption_use(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ctx, _ = _runtime(tmp_path)
    ctx.env["DISPLAY"] = ":0"
    seen: list[dict[str, str]] = []
    _one_key(monkeypatch, terminal=False)
    monkeypatch.setattr(approve.askpass, "askpass_path", lambda: "/usr/bin/safo-askpass")
    monkeypatch.setattr(approve.askpass, "choose_backend", lambda *a: "zenity")
    monkeypatch.setattr(approve.sys, "platform", "linux")
    monkeypatch.setattr(geminisign, "sign", lambda h, p, ns, env, **kw: seen.append(dict(env)) or "SIG")
    assert exempt_touch.sign(ctx, "{}", "gemini-paid once digest: abc | entry 1234", 4.0) == "SIG"
    env = seen[0]
    assert env["SAFO_ASKPASS_TITLE"].startswith("SAFO exemption use")
    assert env["SAFO_ASKPASS_CONTEXT"].startswith("EXEMPTION USE for one dispatch")
    assert "not a model approval" in env["SAFO_ASKPASS_CONTEXT"] and "gemini-paid" in env["SAFO_ASKPASS_CONTEXT"]
    assert len(env["SAFO_ASKPASS_CONTEXT"]) <= 300
