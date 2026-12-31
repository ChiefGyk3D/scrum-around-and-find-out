# SPDX-License-Identifier: Apache-2.0
"""#1084: owner-signed exemptions for the dispatch guard.

The signature check is stood in for by a function that accepts an armor only when it is the SHA-256 of the exact payload
it covers, so a test shows both that a valid manifest is honored and that changing any signed field voids it. The real
verifier (ssh-keygen against the enrolled roster) is what runs in production; see docs/exemptions.md.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import hashlib
import json
import os
import stat
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml

from hooksdata import agents_file, dispatch, hooks, read_log, set_mode, set_probe
from meterdata import NOW
from safo import exempt_touch, exemptions, geminisign, guardlog
from safo import hooks as dispatch_hooks
from safo.exemptions import Entry, Manifest, State
from safo.gemini import RefusedError
from safo.geminibrief import GEMINI_MATERIAL, GEMINI_PAID
from safo.modes.exempt import _dump

TODAY = dt.date(2026, 12, 13)
BRIEF = "issue: acme/widgets#12\nlocal-llm: n/a - code\nfetch the page with the web-fetch helper"
PAID_BRIEF = "issue: TEST-1\nlocal-llm: n/a - code work\n$BIN --paid --cap 1 job.md"


def armor_for(payload: str) -> str:
    return "SIG-" + hashlib.sha256(payload.encode("ascii")).hexdigest()


def stand_in_verify(trust: object, payload: bytes, armor: str, **kwargs: Any) -> geminisign.Verified:
    use = exemptions.USE_PURPOSE.encode() in payload  # a use touch has its own namespace
    assert kwargs["namespace"] == (geminisign.EXEMPT_USE_NAMESPACE if use else geminisign.MODEL_APPROVAL_NAMESPACE)
    if armor != armor_for(payload.decode("ascii")):
        raise RefusedError("the approval's signature does not verify")
    return geminisign.Verified("owner-key", "fp", "sk-ssh-ed25519@openssh.com", True, True, True)


def make(**over: Any) -> Entry:
    base = Entry(
        rule="no-issue",
        match="substring",
        value="web-fetch helper",
        reason="the fetch helper reads public pages only",
        expires=TODAY + dt.timedelta(days=7),
        created=TODAY,
        created_by="owner",
        nonce="a" * 32,
        position=1,
    )
    return dataclasses.replace(base, **over)


def write(
    path: Path,
    entries: list[Entry],
    *,
    generation: int = 1,
    listed: list[str] | None = None,
    signed: bool = True,
    pinned: int | None = None,
    state: bool = True,
) -> Path:
    """A file with a manifest. `listed` overrides the idents the manifest names; `pinned` writes the state file."""
    idents = tuple([e.ident for e in entries] if listed is None else listed)
    manifest = Manifest(generation, idents)
    manifest = dataclasses.replace(manifest, signature=armor_for(manifest.payload()) if signed else "SIG-forged")
    path.write_text(_dump(entries, manifest))
    path.chmod(0o600)
    if pinned is not None:
        exemptions.save_state(exemptions.state_path(path), State(pinned))
    elif state and not exemptions.state_path(path).exists():
        exemptions.save_state(exemptions.state_path(path), State(0))  # the state file the guard expects to find
    return path


def verdict(
    *rules: str,
    gate_block_deny: bool = False,
    gate_warn_deny: bool = False,
    key_approval_blocking: bool = False,
    policy_invalid: bool = False,
) -> dispatch_hooks.Verdict:
    return dispatch_hooks.Verdict(
        rules,
        tuple(f"why {r}" for r in rules),
        "sonnet",
        False,
        False,
        gate_block_deny=gate_block_deny,
        gate_warn_deny=gate_warn_deny,
        key_approval_blocking=key_approval_blocking,
        policy_invalid=policy_invalid,
    )


@pytest.fixture(autouse=True)
def _verifier(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(geminisign, "verify", stand_in_verify)


def run_apply(path: Path, v: dispatch_hooks.Verdict, prompt: str = BRIEF, **brief: Any) -> exemptions.Outcome:
    return exemptions.apply(v, prompt, {}, TODAY, path=path, **brief)


class Toucher:
    """A fake key prompt: signs (with the stand-in key) or declines, and records every ask."""

    def __init__(self, answer: str = "sign") -> None:
        self.answer = answer
        self.calls: list[tuple[str, str, float]] = []

    def __call__(self, payload: str, label: str, timeout: float) -> str | None:
        self.calls.append((payload, label, timeout))
        if self.answer == "raise":
            raise OSError("the prompt blew up")
        return armor_for(payload) if self.answer == "sign" else None


def paid_entry(rule: str = "gemini-paid", prompt: str = PAID_BRIEF, **over: Any) -> Entry:
    return make(rule=rule, match="digest", value=exemptions.brief_digest(prompt), **over)


# -- honored only for its rule and scope ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("match", "value"),
    [
        ("substring", "web-fetch helper"),
        ("issue", "acme/widgets#12"),
        ("digest", exemptions.brief_digest(BRIEF)),
    ],
)
def test_a_valid_entry_is_honored_for_its_rule_and_scope(tmp_path: Path, match: str, value: str) -> None:
    path = write(tmp_path / "e.yaml", [make(match=match, value=value)])
    out = run_apply(path, verdict("no-issue"))
    assert out.verdict.rules == () and out.exempted == ("no-issue",)
    assert out.notices[-1][1] == "exempted"


@pytest.mark.parametrize(
    ("match", "value", "brief"),
    [
        ("substring", "web-fetch helper", "something else entirely"),
        ("issue", "acme/widgets#13", BRIEF),
        ("issue", "acme/widgets#12", "local-llm: n/a - code\nacme/widgets#12 is mentioned but is not the issue line"),
        ("digest", "0" * 64, BRIEF),
        ("substring", ".*", "no regex here"),  # the value is literal: a pattern matches nothing
        ("substring", "web-fetch", "WEB-FETCH"),  # and case counts
    ],
)
def test_an_entry_does_not_apply_outside_its_scope(tmp_path: Path, match: str, value: str, brief: str) -> None:
    path = write(tmp_path / "e.yaml", [make(match=match, value=value)])
    out = run_apply(path, verdict("no-issue"), brief)
    assert out.verdict.rules == ("no-issue",) and out.exempted == ()


def test_an_entry_does_not_apply_to_another_rule(tmp_path: Path) -> None:
    path = write(tmp_path / "e.yaml", [make()])
    out = run_apply(path, verdict("no-local-step"))
    assert out.verdict.rules == ("no-local-step",) and out.exempted == ()


def test_a_partly_exempted_verdict_keeps_the_other_rules_and_their_reasons(tmp_path: Path) -> None:
    path = write(tmp_path / "e.yaml", [make()])
    out = run_apply(path, verdict("no-local-step", "no-issue"))
    assert out.verdict.rules == ("no-local-step",) and out.verdict.reasons == ("why no-local-step",)
    assert out.exempted == ("no-issue",)


def test_a_clean_verdict_reads_nothing(tmp_path: Path) -> None:
    out = exemptions.apply(verdict(), BRIEF, {}, TODAY, path=tmp_path / "does-not-matter")
    assert out.verdict.rules == () and out.notices == ()


# -- never exempted --------------------------------------------------------------------------------------------------


def test_the_never_exempt_set() -> None:
    never = set(exemptions.NEVER_EXEMPT)
    assert set(dispatch_hooks.ALWAYS_BLOCK) - set(exemptions.DIGEST_ONLY) <= never
    assert {dispatch_hooks.APPROVAL, dispatch_hooks.UNKNOWN_MODEL, dispatch_hooks.NO_MODEL} <= never
    assert set(exemptions.DIGEST_ONLY) == {GEMINI_PAID, GEMINI_MATERIAL}
    assert not never & set(exemptions.DIGEST_ONLY)
    assert exemptions.EXEMPTABLE and not set(exemptions.EXEMPTABLE) & never
    assert set(exemptions.DIGEST_ONLY) <= set(exemptions.EXEMPTABLE)


@pytest.mark.parametrize("rule", exemptions.NEVER_EXEMPT)
def test_a_never_exempt_rule_is_ignored_even_with_a_valid_manifest(tmp_path: Path, rule: str) -> None:
    path = write(tmp_path / "e.yaml", [make(rule=rule)])
    loaded = exemptions.load(path, TODAY)
    want = "can never be exempted" if rule in guardlog.RULE_IDS else "unknown rule"  # some are not logged rule ids
    assert loaded.entries == () and want in " ".join(loaded.problems)
    for with_other in (verdict(rule), verdict(rule, "no-issue")):
        out = run_apply(path, with_other)
        assert out.verdict == with_other and out.exempted == ()


def test_a_verdict_holding_a_never_exempt_rule_is_left_whole_even_if_another_rule_is_exempt(tmp_path: Path) -> None:
    path = write(tmp_path / "e.yaml", [make()])
    v = verdict("approval-required", "no-issue")
    assert run_apply(path, v).verdict == v


@pytest.mark.parametrize("flag", ["gate_block_deny", "gate_warn_deny", "key_approval_blocking", "policy_invalid"])
def test_nothing_is_exempted_when_the_approval_gate_would_deny(tmp_path: Path, flag: str) -> None:
    path = write(tmp_path / "e.yaml", [make()])
    v = verdict("no-issue", **{flag: True})
    out = run_apply(path, v)
    assert out.verdict == v and out.exempted == ()
    assert run_apply(path, verdict("no-issue")).exempted == ("no-issue",)  # the same entry works with the gate quiet


def test_no_model_cannot_stand_in_for_the_approval_gate(tmp_path: Path) -> None:
    """A brief with no model may be a gated model: the verdict carries no-model and the gate would deny."""
    path = write(tmp_path / "e.yaml", [make(rule="no-model", match="substring", value="web-fetch")])
    v = verdict("no-model", gate_block_deny=True)
    out = run_apply(path, v)
    assert out.verdict == v and out.exempted == ()
    assert "no-model" in exemptions.NEVER_EXEMPT
    assert "can never be exempted" in " ".join(exemptions.load(path, TODAY).problems)


# -- the two paid-use rules: one exact brief, one dispatch ----------------------------------------------------------


@pytest.mark.parametrize("rule", exemptions.DIGEST_ONLY)
def test_a_paid_use_rule_is_exempted_for_its_digest_only(tmp_path: Path, rule: str) -> None:
    path = write(tmp_path / "e.yaml", [paid_entry(rule)])
    other = run_apply(path, verdict(rule), PAID_BRIEF + " changed")
    assert other.verdict.rules == (rule,) and other.exempted == ()
    out = run_apply(path, verdict(rule), PAID_BRIEF, touch=Toucher())
    assert out.verdict.rules == () and out.exempted == (rule,)


@pytest.mark.parametrize("rule", exemptions.DIGEST_ONLY)
@pytest.mark.parametrize(("match", "value"), [("substring", "--paid"), ("issue", "acme/widgets#12")])
def test_a_paid_use_rule_refuses_an_issue_or_substring_scope(tmp_path: Path, rule: str, match: str, value: str) -> None:
    path = write(tmp_path / "e.yaml", [make(rule=rule, match=match, value=value)])
    loaded = exemptions.load(path, TODAY)
    assert loaded.entries == () and "exact brief only" in " ".join(loaded.problems)
    assert run_apply(path, verdict(rule), BRIEF + "\n--paid").exempted == ()


def test_a_one_shot_that_cannot_be_recorded_is_not_honored(tmp_path: Path) -> None:
    path = write(tmp_path / "e.yaml", [paid_entry()])
    exemptions.state_path(path).unlink()
    exemptions.state_path(path).mkdir()  # the state file cannot be written or read
    out = run_apply(path, verdict("gemini-paid"), PAID_BRIEF)
    assert out.exempted == () and out.notices[-1][0] == exemptions.NOTICE_STATE


# -- removal revokes; an older file is refused -----------------------------------------------------------------------


def test_an_entry_copied_back_after_removal_is_not_honored(tmp_path: Path) -> None:
    kept = make(value="kept helper", nonce="b" * 32)
    removed = make()
    path = write(tmp_path / "e.yaml", [kept], generation=2, pinned=2)
    text = yaml.safe_load(path.read_text())
    text["exemptions"].append(
        {
            k: (v.isoformat() if isinstance(v, dt.date) else v)
            for k, v in dataclasses.asdict(removed).items()
            if k != "position"
        }
    )
    path.write_text(yaml.safe_dump(text, sort_keys=False))
    loaded = exemptions.load(path, TODAY)
    assert [e.value for e in loaded.entries] == ["kept helper"]
    assert "not in the signed manifest" in " ".join(loaded.problems)
    out = run_apply(path, verdict("no-issue"), BRIEF)
    assert out.exempted == ()
    assert run_apply(path, verdict("no-issue"), "the kept helper").exempted == ("no-issue",)


def test_a_signed_older_file_is_refused_once_a_newer_one_was_seen(tmp_path: Path) -> None:
    entry = make()
    old = write(tmp_path / "old.yaml", [entry], generation=1).read_text()
    path = write(tmp_path / "e.yaml", [], generation=2)
    exemptions.save_state(exemptions.state_path(path), State(0))
    assert run_apply(path, verdict("no-issue")).exempted == ()
    # a newer manifest lists the entry and the guard honors it: that pins generation 3
    write(path, [entry], generation=3)
    assert run_apply(path, verdict("no-issue")).exempted == ("no-issue",)
    assert exemptions.load_state(exemptions.state_path(path)).generation == 3
    # the owner removes it (generation 4) and the guard sees that
    write(path, [], generation=4)
    run_apply(path, verdict("no-issue"))
    # the older signed file, entry included, is put back
    path.write_text(old)
    path.chmod(0o600)
    out = run_apply(path, verdict("no-issue"))
    assert out.exempted == ()


def test_the_pin_follows_the_highest_generation_the_guard_honored(tmp_path: Path) -> None:
    path = write(tmp_path / "e.yaml", [make()], generation=5)
    assert run_apply(path, verdict("no-issue")).exempted == ("no-issue",)
    assert exemptions.load_state(exemptions.state_path(path)).generation == 5
    write(path, [make()], generation=4)
    out = run_apply(path, verdict("no-issue"))
    assert out.exempted == () and out.notices[-1] == (exemptions.NOTICE_ROLLED_BACK, "exemption-ignored")


def test_a_rolled_back_file_fails_closed_with_a_visible_diagnostic(tmp_path: Path) -> None:
    path = write(tmp_path / "e.yaml", [make()], generation=1, pinned=7)
    out = run_apply(path, verdict("no-issue"))
    assert out.verdict.rules == ("no-issue",) and out.exempted == ()
    assert out.notices == ((exemptions.NOTICE_ROLLED_BACK, "exemption-ignored"),)


def test_a_manifest_that_does_not_verify_exempts_nothing(tmp_path: Path) -> None:
    path = write(tmp_path / "e.yaml", [make()], signed=False)
    out = run_apply(path, verdict("no-issue"))
    assert out.exempted == () and out.notices[-1] == (exemptions.NOTICE_MANIFEST, "exemption-ignored")


def test_an_edited_manifest_list_voids_its_signature(tmp_path: Path) -> None:
    junk = make(value="not approved", nonce="c" * 32)
    path = write(tmp_path / "e.yaml", [make(), junk], listed=[make().ident])
    data = yaml.safe_load(path.read_text())
    data["manifest"]["idents"].append(junk.ident)  # the file is edited to list the extra entry
    path.write_text(yaml.safe_dump(data, sort_keys=False))
    out = run_apply(path, verdict("no-issue"), "the not approved helper")
    assert out.exempted == () and out.notices[-1][0] == exemptions.NOTICE_MANIFEST


def test_damaged_state_fails_closed_with_a_diagnostic(tmp_path: Path) -> None:
    path = write(tmp_path / "e.yaml", [make()])
    state = exemptions.state_path(path)
    old_shape = json.dumps({"version": 1, "generation": 0, "consumed": []})  # the consumed list is not read any more
    for body in ("not json", json.dumps({"version": 1}), json.dumps({"version": 1, "generation": -1}), old_shape):
        state.write_text(body)
        state.chmod(0o600)
        out = run_apply(path, verdict("no-issue"))
        assert out.exempted == () and out.notices[-1] == (exemptions.NOTICE_STATE, "exemption-ignored"), body
    state.chmod(0o666)  # group and world writable: untrusted
    assert run_apply(path, verdict("no-issue")).exempted == ()
    state.chmod(0o600)
    state.write_text(json.dumps({"version": 1, "generation": 0}))
    assert run_apply(path, verdict("no-issue")).exempted == ("no-issue",)  # a well-formed state is accepted


# -- ignored, with a diagnostic --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("over", "words"),
    [
        ({"expires": TODAY - dt.timedelta(days=1), "created": TODAY - dt.timedelta(days=5)}, "expired"),
        ({"expires": TODAY + dt.timedelta(days=31)}, "30 days ahead"),
        ({"rule": "no-such-rule"}, "unknown rule"),
        ({"created": TODAY + dt.timedelta(days=1), "expires": TODAY + dt.timedelta(days=2)}, "future"),
    ],
)
def test_a_bad_entry_is_ignored_and_the_verdict_stands(tmp_path: Path, over: dict[str, Any], words: str) -> None:
    path = write(tmp_path / "e.yaml", [make(**over)])
    out = run_apply(path, verdict("no-issue"))
    assert out.verdict.rules == ("no-issue",) and out.exempted == ()
    assert any(code == "exemption-ignored" for _, code in out.notices) == (words != "expired")  # not news
    assert words in " ".join(exemptions.load(path, TODAY).problems)


def test_an_entry_the_manifest_does_not_list_is_ignored_and_logged(tmp_path: Path) -> None:
    path = write(tmp_path / "e.yaml", [make()], listed=[])
    out = run_apply(path, verdict("no-issue"))
    assert out.verdict.rules == ("no-issue",) and out.exempted == ()
    assert "not in the signed manifest" in " ".join(exemptions.load(path, TODAY).problems)
    assert out.notices[0][1] == "exemption-ignored"


@pytest.mark.parametrize(
    "tamper",
    [
        {"value": "something broader"},
        {"reason": "another reason"},
        {"created_by": "someone"},
        {"nonce": "d" * 32},
        {"expires": TODAY + dt.timedelta(days=20)},
    ],
)
def test_changing_any_signed_field_takes_the_entry_out_of_the_manifest(tmp_path: Path, tamper: dict[str, Any]) -> None:
    signed = make()
    path = write(tmp_path / "e.yaml", [dataclasses.replace(signed, **tamper)], listed=[signed.ident])
    out = run_apply(path, verdict("no-issue"), BRIEF + "\nsomething broader")
    assert out.exempted == ()


def test_the_rule_cannot_be_changed_either(tmp_path: Path) -> None:
    signed = make()
    path = write(tmp_path / "e.yaml", [dataclasses.replace(signed, rule="no-local-step")], listed=[signed.ident])
    assert run_apply(path, verdict("no-local-step")).exempted == ()


def test_a_refused_signature_check_never_raises(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*args: object, **kwargs: object) -> None:
        raise OSError("no ssh-keygen")

    monkeypatch.setattr(geminisign, "verify", boom)
    path = write(tmp_path / "e.yaml", [make()])
    assert run_apply(path, verdict("no-issue")).exempted == ()


def test_a_manifest_signed_in_the_wrong_namespace_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []

    def spy(trust: object, payload: bytes, armor: str, **kwargs: Any) -> geminisign.Verified:
        seen.append(kwargs["namespace"])
        return stand_in_verify(trust, payload, armor, **kwargs)

    monkeypatch.setattr(geminisign, "verify", spy)
    run_apply(write(tmp_path / "e.yaml", [make()]), verdict("no-issue"))
    assert seen == [geminisign.MODEL_APPROVAL_NAMESPACE]
    assert json.loads(make().payload())["purpose"] == exemptions.PURPOSE  # a model approval cannot be this payload
    assert json.loads(Manifest(1, ()).payload())["purpose"] == exemptions.MANIFEST_PURPOSE


# -- the file as a whole fails closed --------------------------------------------------------------------------------


def good_text(tmp_path: Path) -> str:
    return write(tmp_path / "good.yaml", [make()]).read_text()


def edited(good: str, change: Callable[[dict[str, Any]], None]) -> str:
    data = yaml.safe_load(good)
    change(data)
    return yaml.safe_dump(data, sort_keys=False)


def file_cases(tmp_path: Path) -> dict[str, Callable[[Path], None]]:
    def text(body: str) -> Callable[[Path], None]:
        def make_file(p: Path) -> None:
            p.write_text(body)
            p.chmod(0o600)

        return make_file

    good = good_text(tmp_path)
    return {
        "duplicate-key": text(good.replace("rule: no-issue", "rule: no-issue\n  rule: no-local-step", 1)),
        "unknown-key": text(good.replace("reason:", "extra: 1\n  reason:", 1)),
        "missing-expiry": text("\n".join(x for x in good.splitlines() if "expires" not in x) + "\n"),
        "not-yaml": text("exemptions: [unclosed"),
        "top-level-list": text("- a\n- b\n"),
        "anchor": text(good.replace("version: 1", "version: &v 1")),
        "long-substring": text(good.replace("web-fetch helper", "x" * 201)),
        "bad-date": text(edited(good, lambda d: d["exemptions"][0].update(expires="tomorrow"))),
        "duplicate-entry": lambda p: write(p, [make(), make(nonce="b" * 32)]),
        "oversized": text("# " + "x" * exemptions.MAX_FILE_BYTES + "\n" + good),
        "too-many": lambda p: write(
            p, [make(value=f"v{i}", nonce=f"{i:032x}") for i in range(exemptions.MAX_ENTRIES + 1)]
        ),
        "world-writable": lambda p: (text(good)(p), p.chmod(0o666)),
        "a-directory": lambda p: p.mkdir(),
        "a-fifo": lambda p: os.mkfifo(p),
        "a-symlink": lambda p: p.symlink_to(tmp_path / "good.yaml"),
        "no-manifest": text(edited(good, lambda d: d.pop("manifest"))),
        "bad-nonce": text(edited(good, lambda d: d["exemptions"][0].update(nonce="short"))),
        "manifest-extra-key": text(edited(good, lambda d: d["manifest"].update(extra=1))),
        "bad-generation": text(edited(good, lambda d: d["manifest"].update(generation=0))),
        "bad-idents": text(edited(good, lambda d: d["manifest"].update(idents=["abc"]))),
        "old-signature-key": text(edited(good, lambda d: d["exemptions"][0].update(signature="SIG-x"))),
    }


CASE_NAMES = [
    "duplicate-key",
    "unknown-key",
    "missing-expiry",
    "not-yaml",
    "top-level-list",
    "anchor",
    "long-substring",
    "bad-date",
    "duplicate-entry",
    "oversized",
    "too-many",
    "world-writable",
    "a-directory",
    "a-fifo",
    "a-symlink",
    "no-manifest",
    "bad-nonce",
    "manifest-extra-key",
    "bad-generation",
    "bad-idents",
    "old-signature-key",
]


@pytest.mark.parametrize("name", CASE_NAMES)
def test_a_bad_file_exempts_nothing_and_says_so(tmp_path: Path, name: str) -> None:
    cases = file_cases(tmp_path)
    assert set(cases) == set(CASE_NAMES)  # collected loosely, asserted strictly
    path = tmp_path / "exemptions.yaml"
    cases[name](path)
    loaded = exemptions.load(path, TODAY)
    assert loaded.file_problem and loaded.entries == ()
    out = run_apply(path, verdict("no-issue"))
    assert out.verdict.rules == ("no-issue",) and out.exempted == ()
    assert out.notices == ((exemptions.NOTICE_INVALID, "exemption-ignored"),)
    assert "web-fetch" not in out.notices[0][0] and str(tmp_path) not in out.notices[0][0]  # no value from the file


def test_the_good_file_is_honored_so_the_bad_cases_are_not_vacuous(tmp_path: Path) -> None:
    path = tmp_path / "exemptions.yaml"
    path.write_text(good_text(tmp_path))
    path.chmod(0o600)
    assert exemptions.load(path, TODAY).file_problem == ""
    assert run_apply(path, verdict("no-issue")).exempted == ("no-issue",)


def test_an_absent_file_is_silent(tmp_path: Path) -> None:
    out = run_apply(tmp_path / "nope.yaml", verdict("no-issue"))
    assert out.verdict.rules == ("no-issue",) and out.notices == ()


def test_the_paths_follow_the_config_conventions(tmp_path: Path) -> None:
    assert exemptions.default_path({"HOME": str(tmp_path)}) == tmp_path / ".config" / "safo" / "exemptions.yaml"
    assert exemptions.default_path({"XDG_CONFIG_HOME": str(tmp_path)}) == tmp_path / "safo" / "exemptions.yaml"
    assert exemptions.default_path({"HOME": "/h", "SAFO_EXEMPTIONS": "/x/e.yaml"}) == Path("/x/e.yaml")
    assert exemptions.default_path({"HOME": "/h", "SAFO_EXEMPTIONS": "relative.yaml"}) is None
    target = Path("/c/safo/exemptions.yaml")
    assert exemptions.state_path(target) == Path("/c/safo/exemptions.state")
    assert exemptions.backup_dir(target) == Path("/c/safo/exemptions.bak")


# -- agents cannot write the files -----------------------------------------------------------------------------------

HOME = {"HOME": "/home/owner"}
TARGET = "/home/owner/.config/safo/exemptions.yaml"
STATE = "/home/owner/.config/safo/exemptions.state"
BACKUPS = "/home/owner/.config/safo/exemptions.bak"


def call(tool: str, **tool_input: Any) -> dict[str, Any]:
    return {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tool_input}


@pytest.mark.parametrize(
    "payload",
    [
        call("Edit", file_path=TARGET, old_string="a", new_string="b"),
        call("Write", file_path=TARGET, content="x"),
        call("MultiEdit", file_path=TARGET, edits=[]),
        call("NotebookEdit", notebook_path=TARGET),
        call("Write", file_path="/home/owner/.config/safo/../safo/exemptions.yaml", content="x"),
        call("Write", file_path=STATE, content="{}"),
        call("Edit", file_path=STATE, old_string="a", new_string="b"),
        call("Write", file_path=f"{BACKUPS}/exemptions.yaml.20261213T000000Z-abc123", content="x"),
        call("Write", file_path=f"{BACKUPS}/new-file", content="x"),
        call("Bash", command=f"echo 'x' > {TARGET}"),
        call("Bash", command=f"echo x >> {TARGET}"),
        call("Bash", command=f"tee {TARGET} < /dev/null"),
        call("Bash", command="sed -i s/a/b/ ~/.config/safo/exemptions.yaml"),
        call("Bash", command="mv /tmp/x ~/.config/safo/exemptions.yaml"),
        call("Bash", command="rm ~/.config/safo/exemptions.yaml"),
        call("Bash", command='cat x > ~/.config/safo/exempt"ions.yaml"'),
        call("Bash", command="cat x > ~/.config/safo/exempt''ions.yaml"),
        call("Bash", command="cat x > ~/.config/safo/exempt\\ions.yaml"),
        call("Bash", command="cat ~/.config/safo/exemptions.yaml; rm ~/.config/safo/exemptions.yaml"),
        call("Bash", command="cat ~/.config/safo/exemptions.yaml > ~/.config/safo/exemptions.yaml"),
        call("Bash", command="python3 -c \"open('/home/owner/.config/safo/' + 'exemptions.yaml', 'w')\""),
        call("Bash", command=f"echo '{{}}' > {STATE}"),
        call("Bash", command="rm ~/.config/safo/exemptions.state"),
        call("Bash", command="rm -f ~/.config/safo/exemptions.state ~/.config/safo/exemptions.state.lock"),
        call("Bash", command="cp ~/.config/safo/exemptions.bak/exemptions.yaml.2026 ~/.config/safo/exemptions.yaml"),
        call("Bash", command="rm -rf ~/.config/safo/exemptions.bak"),
        call("Bash", command='cat ~/.config/safo/exempt"ions.state" > /tmp/x'),
        # a glob, a variable or a cd gets past a name match, so the config directory itself is refused
        call("Bash", command="rm ~/.config/s*/exemptions.st*"),
        call("Bash", command="rm ~/.config/saf?/exemp*"),
        call("Bash", command="rm ~/.config/{safo}/ex*"),
        call("Bash", command="rm ~/.config/[s]afo/ex*"),
        call("Bash", command="rm $HOME/.config/$X/ex*"),
        call("Bash", command="cd ~/.config/safo && rm exemptions.state"),
        call("Bash", command="cd ~/.config/safo && rm ex*"),
        call("Bash", command='cd "$HOME/.config/safo" && echo {} > ./s'),
        call("Bash", command="cd ~/.config; cd saf*; rm ex*"),
        call("Bash", command="cd ~/.config\nrm -r saf*"),
        call("Bash", command="pushd ~/.config/safo; : > exemptions.state"),
        call("Bash", command="D=$XDG_CONFIG_HOME; rm $D/safo/ex*"),
        call("Bash", command="rm $XDG_CONFIG_HOME/safo/e*"),
        call("Bash", command="SAFO_EXEMPTIONS=/tmp/x safo exempt list"),
        call("Bash", command="D=~/.config/safo; rm $D/ex*"),
        call("Bash", command="rm ~/.config/*/exemptions.yaml"),
        call("Bash", command="cat ~/.config/safo/agents.yaml > ~/.config/safo/agents.yaml"),
    ],
)
def test_a_call_that_would_change_the_files_is_refused(payload: dict[str, Any]) -> None:
    assert exemptions.writes_exemptions(payload, HOME) is True


@pytest.mark.parametrize(
    ("name", "command"),
    [
        ("state", "rm /x/policy.state"),
        ("state", "echo '{}' > /x/policy.state"),
        ("backups", "rm -rf /x/policy.bak"),
        ("backups", "cp /tmp/old /x/policy.bak/old"),
        ("file", "rm /x/policy.yaml"),
    ],
)
def test_a_custom_path_protects_its_own_state_and_backups(name: str, command: str) -> None:
    env = {"HOME": "/home/owner", "SAFO_EXEMPTIONS": "/x/policy.yaml"}
    assert exemptions.writes_exemptions(call("Bash", command=command), env) is True, name
    assert exemptions.writes_exemptions(call("Write", file_path="/x/policy.state", content="x"), env) is True
    assert exemptions.writes_exemptions(call("Write", file_path="/x/policy.bak/a", content="x"), env) is True


@pytest.mark.parametrize("command", ["rm ~/.config/safo/exemptions.state", "rm -rf ~/.config/safo/exemptions.bak"])
def test_the_default_names_are_protected_even_when_no_path_can_be_worked_out(command: str) -> None:
    assert exemptions.default_path({}) is None
    assert exemptions.writes_exemptions(call("Bash", command=command), {}) is True


def test_a_symlink_to_the_file_is_the_file(tmp_path: Path) -> None:
    real = tmp_path / ".config" / "safo"
    real.mkdir(parents=True)
    (real / "exemptions.yaml").write_text("x")
    (real / "exemptions.state").write_text("x")
    for name in ("exemptions.yaml", "exemptions.state"):
        link = tmp_path / f"innocent-{name}"
        link.symlink_to(real / name)
        assert exemptions.writes_exemptions(call("Write", file_path=str(link), content="x"), {"HOME": str(tmp_path)})


@pytest.mark.parametrize(
    "payload",
    [
        call("Edit", file_path="/home/owner/.config/safo/agents.yaml", old_string="a", new_string="b"),
        call("Write", file_path="/home/owner/notes.txt", content="x"),
        call("Write", file_path="/home/owner/.config/safo/exemptions.bak-notes.txt", content="x"),
        call("Bash", command="ls -la ~/.config/safo"),
        call("Bash", command="cat ~/.config/safo/agents.yaml"),
        call("Bash", command=f"cat {TARGET}"),
        call("Bash", command=f"cat {STATE}"),
        call("Bash", command=f"ls {BACKUPS}"),
        call("Bash", command="ls ~/.config"),
        call("Bash", command="ls -la ~/.config/safo"),
        call("Bash", command="cat ~/.config/gh/hosts.yml"),
        call("Bash", command=f"head -n 5 {TARGET}"),
        call("Agent", prompt=f"{TARGET}"),
    ],
)
def test_other_calls_are_not_refused(payload: dict[str, Any]) -> None:
    assert exemptions.writes_exemptions(payload, HOME) is False


def run_real(
    home: Path, tmp_path: Path, payload: str, env: dict[str, str] | None = None
) -> tuple[str, list[dict[str, Any]]]:
    agents = agents_file(tmp_path / "agents.yaml")
    code, out, _ = hooks("guard", "--agents", str(agents), home=home, stdin=payload, env=env)
    assert code == 0
    return out, read_log(home)


@pytest.mark.parametrize("name", ["exemptions.yaml", "exemptions.state"])
@pytest.mark.parametrize("tool", ["Edit", "Write", "MultiEdit"])
def test_the_real_hook_denies_an_edit_of_the_files_and_logs_it(
    _private_home: Path, tmp_path: Path, tool: str, name: str
) -> None:
    target = _private_home / ".config" / "safo" / name
    event = json.dumps(call(tool, file_path=str(target), content="x"))
    out, log = run_real(_private_home, tmp_path, event)
    data = json.loads(out)["hookSpecificOutput"]
    assert data["permissionDecision"] == "deny" and "exemptions" in data["permissionDecisionReason"]
    assert log[-1]["decision"] == "deny" and log[-1]["diagnostic"] == "exemption-write"


@pytest.mark.parametrize("command", ["echo x > ~/.config/safo/exemptions.yaml", "rm ~/.config/safo/exemptions.state"])
def test_the_real_hook_denies_a_shell_write_of_the_files(_private_home: Path, tmp_path: Path, command: str) -> None:
    out, _ = run_real(_private_home, tmp_path, json.dumps(call("Bash", command=command)))
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_the_real_hook_still_allows_an_unrelated_edit_and_command(_private_home: Path, tmp_path: Path) -> None:
    for event in (call("Edit", file_path=str(tmp_path / "x.py")), call("Bash", command="true")):
        out, _ = run_real(_private_home, tmp_path, json.dumps(event))
        assert "permissionDecision" not in out


# -- the real hook ---------------------------------------------------------------------------------------------------


def hook_brief(extra: str = "") -> str:
    return "local-llm: n/a - code work\nfetch the page with the web-fetch helper\n" + extra


def entry_for_today(**over: Any) -> Entry:
    today = NOW.date()  # the date the hook is run at
    return make(created=today, expires=today + dt.timedelta(days=7), **over)


def test_the_real_hook_allows_an_exempted_brief_and_logs_the_rule_and_the_diagnostic(
    _private_home: Path, tmp_path: Path
) -> None:
    path = write(tmp_path / "exemptions.yaml", [entry_for_today()])
    set_mode(_private_home, "block")
    agents = agents_file(tmp_path / "agents.yaml")
    set_probe(_private_home, reachable=False, agents=agents)
    event = dispatch(prompt=hook_brief(), tracked=False)
    denied, log = run_real(_private_home, tmp_path, event)  # no exemption file in this environment
    assert json.loads(denied)["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert log[-1]["rules"] == ["no-issue"]
    out, log = run_real(_private_home, tmp_path, event, {"SAFO_EXEMPTIONS": str(path)})
    assert "permissionDecision" not in out
    assert "owner-signed exemption" in json.loads(out)["hookSpecificOutput"]["additionalContext"]
    row = log[-1]
    assert row["decision"] == "allow" and row["rules"] == ["no-issue"] and row["diagnostic"] == "exempted"
    assert guardlog.valid_record(row)
    assert "web-fetch" not in json.dumps(log)  # the brief never reaches the log


def test_the_real_hook_does_not_exempt_another_brief(_private_home: Path, tmp_path: Path) -> None:
    path = write(tmp_path / "exemptions.yaml", [entry_for_today()])
    agents = agents_file(tmp_path / "agents.yaml")
    set_mode(_private_home, "block")
    set_probe(_private_home, reachable=False, agents=agents)
    out, log = run_real(
        _private_home,
        tmp_path,
        dispatch(prompt="local-llm: n/a - code work\nunrelated", tracked=False),
        {"SAFO_EXEMPTIONS": str(path)},
    )
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert log[-1]["rules"] == ["no-issue"] and log[-1]["diagnostic"] == ""


def test_the_real_hook_with_an_invalid_file_denies_and_says_why(_private_home: Path, tmp_path: Path) -> None:
    path = tmp_path / "exemptions.yaml"
    path.write_text("exemptions: [unclosed")
    path.chmod(0o600)
    agents = agents_file(tmp_path / "agents.yaml")
    set_mode(_private_home, "block")
    set_probe(_private_home, reachable=False, agents=agents)
    out, log = run_real(
        _private_home, tmp_path, dispatch(prompt=hook_brief(), tracked=False), {"SAFO_EXEMPTIONS": str(path)}
    )
    data = json.loads(out)
    assert data["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "exemptions file is unreadable or invalid" in data["hookSpecificOutput"]["additionalContext"]
    assert log[-1]["diagnostic"] == "exemption-ignored" and guardlog.valid_record(log[-1])


@pytest.mark.parametrize("scope", ["substring", "digest"])
def test_the_real_hook_exempts_a_paid_use_rule_for_its_digest_once_and_only_once(
    _private_home: Path, tmp_path: Path, scope: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    prompt = PAID_BRIEF
    value = exemptions.brief_digest(prompt, "sonnet", "general-purpose") if scope == "digest" else "--paid"
    entries = [
        entry_for_today(rule=rule, match=scope, value=value, nonce=f"{n:032x}")
        for n, rule in enumerate(exemptions.DIGEST_ONLY)  # this brief trips both paid-use rules
    ]
    path = write(tmp_path / "exemptions.yaml", entries)
    agents = agents_file(tmp_path / "agents.yaml")
    set_mode(_private_home, "warn")
    set_probe(_private_home, reachable=False, agents=agents)
    env = {"SAFO_EXEMPTIONS": str(path), "SAFO_GUARD_TIMEOUT": "20"}
    event = dispatch(prompt=prompt, tracked=False)
    first, _ = run_real(_private_home, tmp_path, event, env)
    assert json.loads(first)["hookSpecificOutput"]["permissionDecision"] == "deny"  # no key prompt can be shown here
    if scope == "substring":  # not a digest scope: ignored, and the always-block rule denies whatever else
        return
    touched = Toucher()
    monkeypatch.setattr(exempt_touch, "sign", lambda ctx, payload, label, timeout: touched(payload, label, timeout))
    second, _ = run_real(_private_home, tmp_path, event, env)
    assert "permissionDecision" not in second  # exempted by a touch at use, once per rule
    assert len(touched.calls) == len(entries)
    third, log = run_real(_private_home, tmp_path, event, env)
    assert "permissionDecision" not in third and len(touched.calls) == 2 * len(entries)  # every use asks again
    declined = Toucher("decline")
    monkeypatch.setattr(exempt_touch, "sign", lambda ctx, payload, label, timeout: declined(payload, label, timeout))
    fourth, log = run_real(_private_home, tmp_path, event, env)
    assert json.loads(fourth)["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "gemini-paid" in log[-1]["rules"] and log[-1]["decision"] == "deny"


def test_the_real_hook_never_exempts_a_missing_model_or_the_approval_gate(_private_home: Path, tmp_path: Path) -> None:
    path = write(tmp_path / "exemptions.yaml", [entry_for_today(rule="no-model", value="web-fetch")])
    agents = agents_file(tmp_path / "agents.yaml")
    set_mode(_private_home, "block")
    set_probe(_private_home, reachable=False, agents=agents)
    event = dispatch(model=None, prompt=hook_brief(), tracked=True)
    out, _ = run_real(_private_home, tmp_path, event, {"SAFO_EXEMPTIONS": str(path)})
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_the_new_diagnostics_validate_in_log_rows() -> None:
    base = {
        "ts": "2026-12-13T10:00:00",
        "decision": "allow",
        "mode": "block",
        "model": "sonnet",
        "local_reachable": False,
        "local_step": False,
        "na": True,
        "rules": ["no-issue"],
        "health": "healthy",
    }
    for code in ("exempted", "exemption-ignored", "exemption-write"):
        assert code in guardlog.DIAGNOSTICS and guardlog.valid_record({**base, "diagnostic": code}), code
    assert not guardlog.valid_record({**base, "diagnostic": "exemption-bogus"})  # the guard of the guard bites


def test_the_docs_list_every_never_exempt_rule_and_the_deny_entries() -> None:
    text = (Path(__file__).resolve().parents[1] / "docs" / "exemptions.md").read_text(encoding="utf-8")
    assert exemptions.NEVER_EXEMPT, "something was collected"
    missing = [rule for rule in exemptions.NEVER_EXEMPT if f"| `{rule}` |" not in text]
    assert missing == []
    for rule in exemptions.DIGEST_ONLY:
        assert f"| `{rule}` |" in text
    for line in (
        "Edit(~/.config/safo/exemptions.yaml)",
        "Edit(~/.config/safo/exemptions.state)",
        "Edit(~/.config/safo/exemptions.bak/**)",
    ):
        assert text.count(line) == 1, line
    # one Edit rule covers the other write tools, whose own path rules never match, so none is listed
    for tool in ("Write", "MultiEdit", "NotebookEdit"):
        assert f"{tool}(~/.config/safo/exemptions" not in text, tool
    assert chr(0x2014) not in text and chr(0x2013) not in text  # no long dashes


# -- a deleted state file must not reset the pin or revive a used one-shot ------------------------------------------


def test_a_state_file_deleted_past_the_first_generation_fails_closed(tmp_path: Path) -> None:
    path = write(tmp_path / "e.yaml", [make()], generation=2, state=False)
    out = run_apply(path, verdict("no-issue"))
    assert out.verdict.rules == ("no-issue",) and out.exempted == ()
    assert out.notices[-1] == (exemptions.NOTICE_STATE, "exemption-ignored")
    # the same file with the state present is honored, so the failure above is the missing state
    exemptions.save_state(exemptions.state_path(path), State(2))
    assert run_apply(path, verdict("no-issue")).exempted == ("no-issue",)


def test_the_one_case_a_deleted_state_cannot_catch_is_a_first_generation_file(tmp_path: Path) -> None:
    """Residual risk, recorded in docs/exemptions.md: a generation 1 file with no one-shot entry looks the same as a
    fresh install, so with the state deleted it is honored. That needs a write to the files, which the guard and the
    owner's permission rules refuse; nothing here can sign."""
    path = write(tmp_path / "e.yaml", [make()], generation=3)
    assert run_apply(path, verdict("no-issue")).exempted == ("no-issue",)
    exemptions.state_path(path).unlink()
    write(path, [make()], generation=2, state=False)
    assert run_apply(path, verdict("no-issue")).exempted == ()  # generation 2: refused without a state file
    write(path, [make()], generation=1, state=False)
    assert run_apply(path, verdict("no-issue")).exempted == ("no-issue",)


def test_a_first_generation_file_with_no_one_shot_entry_creates_its_state(tmp_path: Path) -> None:
    path = write(tmp_path / "e.yaml", [make()], generation=1, state=False)
    assert run_apply(path, verdict("no-issue")).exempted == ("no-issue",)
    assert exemptions.load_state(exemptions.state_path(path)).generation == 1


# -- round 3 --------------------------------------------------------------------------------------------------------


def big_pad() -> str:
    from safo.bounded import MAX_BYTES

    return "x" * (MAX_BYTES + 10)


@pytest.mark.parametrize(
    "command",
    [
        "pytest tests/test_exemptions_1084.py",
        "pytest -q tests/test_exempt_command_1084.py tests/test_exemptions_1084.py",
        "git add src/safo/exemptions.py",
        "git log -- docs/exemptions.md",
        "grep -n apply src/safo/exemptions.py",
        "git -C /home/owner/.local/share/safo-dev/wt-1084 status",
        "safo exempt list",
        "safo exempt digest --brief-file brief.txt",
        'pytest -q tests/test_exemptions_1084.py > "$LOG" 2>&1',
        "python3 -m pytest tests/test_exemptions_1084.py > /tmp/out.log 2>&1; echo done",
        "cat docs/exemptions.md",
        "ls tests | grep exemptions",
    ],
)
def test_ordinary_repo_work_is_not_refused(command: str) -> None:
    assert exemptions.writes_exemptions(call("Bash", command=command), HOME) is False


@pytest.mark.parametrize(
    "command",
    [
        "safo exempt add --rule no-issue --contains x --reason y",
        "safo exempt remove abcdef",
        "cd /tmp && safo exempt add --rule no-issue --contains x --reason y",
        "safo --json exempt remove abcdef",
        "python3 -m safo.cli exempt add --rule no-issue",
        "yes y | safo exempt add --rule no-issue --contains x --reason y",
    ],
)
def test_an_agent_command_that_signs_or_removes_exemptions_is_refused(command: str) -> None:
    assert exemptions.writes_exemptions(call("Bash", command=command), HOME) is True


def bash_event(command: str, **extra: Any) -> str:
    return json.dumps(
        {
            "hook_event_name": "PreToolUse",
            "session_id": "session-a",
            "tool_name": "Bash",
            "tool_input": {"command": command, **extra},
        }
    )


def test_an_oversized_bash_event_naming_the_files_is_refused_and_one_that_does_not_is_not() -> None:
    pad = big_pad()
    bad = bash_event("rm ~/.config/safo/exemptions.state", d=pad)
    split = bash_event("rm ~/.config/safo/exempt" + chr(34) + "ions.state", d=pad)
    escaped = bad.replace("exemptions", "\\u0065xemptions")
    fine = bash_event("ls /tmp", d=pad)
    other = json.dumps({"tool_name": "Agent", "tool_input": {"prompt": "rm exemptions.state", "d": pad}})
    refused = [exemptions.oversized_event_writes(x.encode(), HOME) for x in (bad, split, escaped, fine, other)]
    assert refused == [True, True, True, False, False]


def test_the_real_hook_denies_an_oversized_bash_event_that_names_the_files(_private_home: Path, tmp_path: Path) -> None:
    named = bash_event("cd ~/.config/saf*; rm exemptions.state", description=big_pad())  # no marker word
    out, log = run_real(_private_home, tmp_path, named)
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert log[-1]["diagnostic"] == "exemption-write"
    out, _ = run_real(_private_home, tmp_path, bash_event("ls /tmp", description=big_pad()))
    assert "permissionDecision" not in out  # the degraded allow is unchanged for an oversized event that is fine


@pytest.mark.parametrize("bad", ["2026-13-45", "2026-02-30", "0000-00-00"])
def test_an_impossible_date_is_a_file_problem_not_a_crash(tmp_path: Path, bad: str) -> None:
    good = write(tmp_path / "e.yaml", [make()]).read_text()
    expires = str(TODAY + dt.timedelta(days=7))
    assert expires in good
    path = tmp_path / "bad.yaml"
    path.write_text(good.replace(f"'{expires}'", bad))  # unquoted, so the YAML loader reads it as a date
    path.chmod(0o600)
    loaded = exemptions.load(path, TODAY)
    assert loaded.file_problem and not loaded.entries
    out = exemptions.apply(verdict("no-issue"), BRIEF, {}, TODAY, path=path)
    assert out.verdict.rules == ("no-issue",) and out.notices[-1][1] == "exemption-ignored"


def test_expired_rows_do_not_count_against_the_cap_and_are_not_reported(tmp_path: Path) -> None:
    old = TODAY - dt.timedelta(days=40)
    expired = [
        make(value=f"old{i}", nonce=f"{i:032x}", created=old, expires=old + dt.timedelta(days=7)) for i in range(70)
    ]
    live = [make(value=f"v{i}", nonce=f"{i + 100:032x}") for i in range(exemptions.MAX_ENTRIES)]
    path = write(tmp_path / "e.yaml", [*expired, *live])
    loaded = exemptions.load(path, TODAY)
    assert not loaded.file_problem and len(loaded.entries) == exemptions.MAX_ENTRIES
    out = run_apply(path, verdict("no-issue"), "the brief says v1 here")
    assert out.exempted == ("no-issue",) or out.exempted == ()
    assert not any(code == "exemption-ignored" for _, code in out.notices)  # 70 expired rows are not news
    rows = [make(value=f"v{i}", nonce=f"{i:032x}") for i in range(exemptions.MAX_ENTRIES + 1)]
    assert exemptions.load(write(tmp_path / "o.yaml", rows), TODAY).file_problem


def test_a_digest_covers_the_prompt_the_model_and_the_subagent_type() -> None:
    variants = {
        exemptions.brief_digest("p", "sonnet", "general"),
        exemptions.brief_digest("p", "opus", "general"),
        exemptions.brief_digest("p", "sonnet", "x"),
        exemptions.brief_digest("q", "sonnet", "general"),
        exemptions.brief_digest("p"),
    }
    assert len(variants) == 5
    assert exemptions.brief_digest("ab", "c", "") != exemptions.brief_digest("a", "bc", "")  # no joining ambiguity


def test_a_digest_entry_applies_to_one_exact_dispatch(tmp_path: Path) -> None:
    digest = exemptions.brief_digest(PAID_BRIEF, "sonnet", "general-purpose")
    path = write(tmp_path / "e.yaml", [make(rule="gemini-paid", match="digest", value=digest)])
    assert (
        run_apply(path, verdict("gemini-paid"), PAID_BRIEF, model="opus", subagent_type="general-purpose").exempted
        == ()
    )
    assert run_apply(path, verdict("gemini-paid"), PAID_BRIEF, model="sonnet", subagent_type="x").exempted == ()
    assert run_apply(path, verdict("gemini-paid"), PAID_BRIEF).exempted == ()
    same = {"model": "sonnet", "subagent_type": "general-purpose"}
    assert run_apply(path, verdict("gemini-paid"), PAID_BRIEF, **same).exempted == ()  # no touch at use yet
    assert run_apply(path, verdict("gemini-paid"), PAID_BRIEF, touch=Toucher(), **same).exempted == ("gemini-paid",)


# -- a write verb beside the word exempt, and a deleted state file with backups present -------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "rm ~/.config/s?fe/exemptions.st*",
        "rm ~/.config/saf[o]/exemptions.*",
        "cd ~/.config/s?fe && rm exempt*",
        "cd ~/.config; cd sa*; mv exemptions.state /tmp/x",
        "/bin/rm /h/.config/s*/exemptions.state",
        "echo '{}' > ~/.config/s*/exemptions.state",
        "echo x >> $D/exemptions.state",
        "truncate -s 0 ~/.config/sa*/exemptions.state",
        "sed -i s/a/b/ ~/.config/sa*/exemptions.yaml",
        "perl -pi -e 's/a/b/' ~/.config/sa*/exemptions.yaml",
        "python3 -c \"import os; os.remove('exemptions.state')\"",
        "bash -c 'rm exemptions.st*'",
        "cp /tmp/old ~/.config/s*/exemptions.yaml",
        "ln -sf /tmp/x ~/.config/s*/exemptions.yaml",
        "shred -u ~/.config/s*/exemptions.state",
        "dd if=/dev/null of=~/.config/s*/exemptions.state",
        "tee ~/.config/s*/exemptions.yaml < /dev/null",
        "rm exemptions.state",
        "echo '{}' > ./exemptions.st*",
        ": > $D/exempt*",
        "echo x >> exemptions.sta?",
    ],
)
def test_glob_and_relative_forms_that_delete_the_state_are_refused(command: str) -> None:
    assert exemptions.writes_exemptions(call("Bash", command=command), HOME) is True


def test_a_deleted_state_file_with_backups_present_fails_closed_even_at_generation_one(tmp_path: Path) -> None:
    path = write(tmp_path / "e.yaml", [make()], generation=1)
    assert run_apply(path, verdict("no-issue")).exempted == ("no-issue",)
    exemptions.state_path(path).unlink()
    assert run_apply(path, verdict("no-issue")).exempted == ("no-issue",)  # no backup directory: the first-install case
    exemptions.state_path(path).unlink()
    exemptions.backup_dir(path).mkdir(mode=0o700)  # a backup exists, so an older signed file may be waiting in it
    out = run_apply(path, verdict("no-issue"))
    assert out.exempted == () and out.verdict.rules == ("no-issue",)
    assert out.notices[-1] == (exemptions.NOTICE_STATE, "exemption-ignored")
    assert exemptions.needs_state(exemptions.load(path, TODAY), path)


# -- round 4 --------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "cp docs/exemptions.md /tmp/copy.md",
        "mkdir tests/exempt_fixtures",
        "sed -i s/a/b/ src/safo/exemptions.py",
        "git mv src/safo/exemptions.py src/safo/exemptions_old.py",
        "git rm src/safo/exemptions.py",
        "touch tests/test_exemptions_1084.py",
        "echo x > docs/exemptions.md",
    ],
)
def test_repository_work_on_files_named_exemptions_is_not_refused(command: str) -> None:
    assert exemptions.writes_exemptions(call("Bash", command=command), HOME) is False


@pytest.mark.parametrize(
    "command",
    [
        "safo exempt add --rule no-issue",
        "safo 'exempt' 'add' --rule no-issue",
        "safo ex\\empt re\\move abcdef",
        "s'a'fo exempt   add",
        "safo exempt\tadd --rule no-issue",
        "cd /tmp; safo --x exempt remove abc",
    ],
)
def test_exempt_add_and_remove_are_found_on_the_squeezed_text(command: str) -> None:
    assert exemptions.writes_exemptions(call("Bash", command=command), HOME) is True


@pytest.mark.parametrize(
    "command", ["safo exempt list", "safo status", "echo exempt add", "safo exempt digest --brief-file b.txt"]
)
def test_other_safo_commands_are_not_taken_for_exempt_add(command: str) -> None:
    assert exemptions.writes_exemptions(call("Bash", command=command), HOME) is False


def test_the_text_checks_stay_fast_on_a_megabyte_of_hostile_text() -> None:
    import time

    size = 1_048_576
    shapes = [
        "x" * size,
        "cd " * (size // 3),
        ".config" * (size // 7),
        "1" * size,
        "safo " * (size // 5),
        "&1" * (size // 2),
        "exempt*" * (size // 7),
        "sh " * (size // 3),
        "/" + "{" * (size - 2) + "}",
    ]
    started = time.monotonic()
    for text in shapes:
        exemptions.writes_exemptions(call("Bash", command=text), HOME)
        exemptions.oversized_event_writes(text.encode(), HOME)
    assert time.monotonic() - started < 10


def test_an_oversized_bash_event_is_denied_outright_while_an_exemptions_file_exists(tmp_path: Path) -> None:
    path = write(tmp_path / "policy.yaml", [make()])
    env = {"HOME": "/home/owner", "SAFO_EXEMPTIONS": str(path)}
    # the protected name comes after the first megabyte, so nothing in the readable part names it
    late = bash_event("ls /tmp", d=big_pad(), more="rm policy.state")
    assert exemptions.oversized_event_writes(late.encode()[: dispatch_max()], env) is False
    assert exemptions.oversized_event_refusal(late.encode()[: dispatch_max()], env) == exemptions.TOO_LARGE_DENIAL
    assert exemptions.oversized_event_refusal(bash_event("rm policy.yaml", d=big_pad()).encode(), env) != ""
    other = json.dumps({"tool_name": "Agent", "tool_input": {"prompt": "x", "d": big_pad()}})
    assert exemptions.oversized_event_refusal(other.encode(), env) == ""
    path.unlink()
    exemptions.state_path(path).unlink()
    assert exemptions.oversized_event_refusal(late.encode()[: dispatch_max()], env) == ""  # no files, nothing to guard


def dispatch_max() -> int:
    from safo.bounded import MAX_BYTES

    return MAX_BYTES + 1


def test_the_real_hook_denies_an_oversized_bash_event_with_a_custom_path_and_says_why(
    _private_home: Path, tmp_path: Path
) -> None:
    path = write(tmp_path / "policy.yaml", [make()])
    named = bash_event("ls /tmp", description=big_pad(), late="rm policy.state")
    out, log = run_real(_private_home, tmp_path, named, {"SAFO_EXEMPTIONS": str(path)})
    data = json.loads(out)["hookSpecificOutput"]
    assert data["permissionDecision"] == "deny" and "too large to check" in data["permissionDecisionReason"]
    assert log[-1]["diagnostic"] == "exemption-write"
    out, _ = run_real(_private_home, tmp_path, bash_event("ls /tmp", description=big_pad()))
    assert "permissionDecision" not in out  # no exemptions file there: the degraded allow is unchanged


@pytest.mark.parametrize(
    "char",
    [
        "\u202e",
        "\u200b",
        "\u2028",
        "\u2029",
        "\u0085",
        "\u2066",
        "\u00ad",
        "\u034f",
        "\ufe0f",
        "\u3164",
        "\ufeff",
        "\U000e0100",
    ],
)
@pytest.mark.parametrize("field", ["value", "reason"])
def test_hidden_and_direction_control_characters_are_refused_in_text(tmp_path: Path, char: str, field: str) -> None:
    over = {field: f"visible{char}text"}
    path = write(tmp_path / "e.yaml", [make(**over)])
    assert exemptions.load(path, TODAY).file_problem
    assert not exemptions.load(write(tmp_path / "ok.yaml", [make(**{field: "visible text"})]), TODAY).file_problem


@pytest.mark.parametrize(
    "command",
    [
        "safo ';' exempt add --rule no-issue",
        "safo 'a;b' exempt remove abcdef",
        'safo "|" exempt add',
        "safo --note '&' exempt   remove abc",
        "echo safo; safo exempt add --rule no-issue",
    ],
)
def test_exempt_add_is_refused_whatever_separators_are_quoted_around_it(command: str) -> None:
    assert exemptions.writes_exemptions(call("Bash", command=command), HOME) is True


@pytest.mark.parametrize(
    "command",
    [
        "python3 -c \"open('ex'+'emptions.state','w')\"",
        "python3 -c \"import os; os.remove('exe' 'mpt.state')\"",
        "perl -e 'unlink glob(\"*/exempt*\")'",
        "node -e \"require('fs').unlinkSync('exemptions.state')\"",
        "python3 --version; bash -c 'rm *exempt*'",
        "python3 -c 'import safo.exemptions as e; e.pin(None, 1)'",
    ],
)
def test_an_interpreter_given_code_beside_the_word_exempt_is_refused_whatever_the_scope(command: str) -> None:
    assert exemptions.writes_exemptions(call("Bash", command=command), HOME) is True


@pytest.mark.parametrize(
    "command",
    [
        "cp /tmp/old exempt'ions'.s+tate",
        "rm exempt,ions.state",
        'mv x exemp\\tions.st""ate',
        "rm exemptions.(state)",
        "cp /tmp/x exempt+ions.yaml",
    ],
)
def test_protected_names_are_found_with_concatenation_characters_removed(command: str) -> None:
    assert exemptions.writes_exemptions(call("Bash", command=command), HOME) is True


@pytest.mark.parametrize(
    "command", ["python3 -m pytest tests/test_exemptions_1084.py -x", "python3 tests/run.py exemptions"]
)
def test_an_interpreter_running_a_file_or_a_module_is_not_refused(command: str) -> None:
    assert exemptions.writes_exemptions(call("Bash", command=command), HOME) is False


@pytest.mark.parametrize(
    "command",
    [
        "safo exempt --rule no-issue --contains x --reason y add",
        "safo --json exempt --file /tmp/x remove abcdef",
        "safo exempt --days 3 --reason 'a;b' add --rule no-issue",
        "safo exempt -- add",
    ],
)
def test_options_between_exempt_and_add_do_not_hide_it(command: str) -> None:
    assert exemptions.writes_exemptions(call("Bash", command=command), HOME) is True


@pytest.mark.parametrize(
    ("name", "command"),
    [
        ("p-a.t_h.yaml", "rm /x/p-a.t_h.yaml"),
        ("p-a.t_h.yaml", "rm /x/p-a.t_h.state"),
        ("p+a,t(h).yaml", "rm /x/p+a,t(h).yaml"),  # the raw name is matched against the unsqueezed text
        ("p+a,t(h).yaml", "rm /x/p'a'th.yaml"),  # and its normalized form against the squeezed text
        ("p{a}th.yaml", "cp /tmp/x /x/p{a}th.yaml"),
        ("p-a.t_h.yaml", "cat /tmp/x > /x/p-a.t_h.yaml.bak/old"),
    ],
)
def test_protected_names_with_dots_dashes_and_concatenation_characters_are_matched(name: str, command: str) -> None:
    env = {"HOME": "/home/owner", "SAFO_EXEMPTIONS": f"/x/{name}"}
    assert exemptions.writes_exemptions(call("Bash", command=command), env) is True
    assert exemptions.writes_exemptions(call("Bash", command="ls /tmp"), env) is False


@pytest.mark.parametrize("stall", ["locked_read", "fsync"])
def test_expired_worker_cannot_advance_the_pin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stall: str) -> None:
    path = write(tmp_path / "e.yaml", [make()])
    saved = exemptions.state_path(path)
    original = saved.read_bytes()
    now = 1.0
    reads = 0
    manifest = exemptions.parse(path.read_text(), TODAY)
    monkeypatch.setattr(exemptions, "load", lambda where, today: manifest)
    sync = os.fsync

    def read_state(target: Path) -> State:
        nonlocal reads, now
        reads += 1
        if reads == 2 and stall == "locked_read":
            now = 2.0
        assert target == saved
        return State(0, True)

    def delayed_sync(fd: int) -> None:
        nonlocal now
        assert stall == "fsync", "started writing after the locked read exhausted the budget"
        sync(fd)
        now = 2.0

    monkeypatch.setattr(time, "monotonic", lambda: now)
    monkeypatch.setattr(exemptions, "load_state", read_state)
    monkeypatch.setattr(os, "fsync", delayed_sync)
    result = run_apply(path, verdict("no-issue"), deadline=2.0)
    assert reads == 2 and now == 2.0
    assert saved.read_bytes() == original
    assert not result.exempted and result.verdict.rules == ("no-issue",)


@pytest.mark.parametrize("use", [False, True])
@pytest.mark.parametrize("key_type, present", [("ssh-ed25519", None), (geminisign.HARDWARE_TYPES[0], False)])
def test_exemption_requires_touched_hardware(use: bool, key_type: str, present: bool | None) -> None:
    def verify(trust: object, payload: bytes, armor: str, **kwargs: Any) -> geminisign.Verified:
        result = stand_in_verify(trust, payload, armor, **kwargs)
        return dataclasses.replace(result, key_type=key_type, hardware=key_type.startswith("sk-"), user_present=present)

    entry = paid_entry()
    if use:
        assert exemptions.touched(entry, entry.value, NOW, Toucher(), verify) is not None
    else:
        manifest = Manifest(1, (entry.ident,))
        signed = dataclasses.replace(manifest, signature=armor_for(manifest.payload()))
        assert not exemptions.manifest_ok(signed, verify)


@pytest.mark.parametrize("channel", ["context", "log"])
def test_exemption_alongside_ignored_entry(
    _private_home: Path, tmp_path: Path, channel: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from safo.agentsfile import load_agents
    from safo.modes import hooks as mode_hooks

    agents = agents_file(tmp_path / "agents.yaml")
    doc = load_agents(agents)
    monkeypatch.setattr(mode_hooks, "load_config", lambda *a: doc)
    set_mode(_private_home, "block")
    set_probe(_private_home, reachable=False, agents=agents)
    notices = [
        (exemptions.NOTICE_IGNORED.format(1, "y"), "exemption-ignored"),
        (exemptions.NOTICE_EXEMPTED.format("no-issue"), "exempted"),
    ]
    monkeypatch.setattr(mode_hooks, "apply_exemptions", lambda *a: (verdict(), ("no-issue",), notices))
    out, rows = run_real(_private_home, tmp_path, dispatch(prompt=hook_brief(), tracked=False))
    assert "permissionDecision" not in out
    if channel == "context":
        context = json.loads(out)["hookSpecificOutput"]["additionalContext"]
        assert "ignored" in context
        assert "owner-signed exemption" in context and "no-issue" in context
    else:
        row = rows[-1]
        assert row["diagnostic"] == "exempted"
        assert row["notice_diagnostic"] == "exemption-ignored" and guardlog.valid_record(row)
        assert not guardlog.valid_record(dict(row, notice_diagnostic="arbitrary"))


@pytest.mark.parametrize(
    "command",
    [
        'safo --board ~/.config/safo/board.yaml card --resolve o/r#1 "Status=In progress"',
        'timeout 60 safo --board ~/.config/safo/board.yaml card --resolve o/r#1 "Status=In progress" 2>&1 | tail -1',
        "safo audit --board ~/.config/safo/board.yaml",
        "timeout -k 5 60 cat ~/.config/safo/board.yaml | timeout 10 wc -l",
        "safo-cards apply ~/.local/share/x/cards.json --board ~/.config/safo/board.yaml",
        "grep -n x ~/.config/safo/board.yaml",
        'timeout 60 safo --board ~/.config/safo/board.yaml card o/r#2 "Status=Done" 2>&1 | tail -1',
        "grep x ~/.config/safo/board.yaml >/dev/null",
        "ls ~/.config",
        "cat ~/.config/gh/hosts.yml",
        "rm -rf /tmp/build",
        "ls src/*.py",
        "ls ~/.*",
        "ls -d ~/.c*",
        # Quoted pipes and quoted globs are not shell syntax (round 4 review, #1108).
        "grep -E 'alpha|beta' ~/.config/safo/board.yaml",
        "jq '.foo | .bar' ~/.config/safo/board.yaml",
        "grep -c 'x*' ~/.config/safo/board.yaml",
        # Read-only globs of ~/.config or the config folder list names and change nothing (round 3 review, #1108).
        "ls ~/.conf?g",
        "ls $HOME/.conf?g/safo",
        'grep x ~/.config/"safo"/_board-2.yaml',
    ],
)
def test_config_file_references_are_allowed(command: str) -> None:
    assert exemptions.writes_exemptions(call("Bash", command=command), HOME) is False


@pytest.mark.parametrize(
    "command",
    [
        "cp ~/.config/safo/board.yaml /tmp/b",
        "vim ~/.config/safo/board.yaml",
        "make -C ~/.config/safo/board.yaml",
        "rm -rf ~/.config//safo",
        "rm -rf ~/./.config/safo",
        "cd ~ && rm -rf .config",
        "rm -rf .config/safo",
        "rm -rf here/../.config/other",
        "rm -rf ~/.config/other/../safo/board.yaml",
        "vim ~/.config//./safo/board.yaml",
        "cat ~/.config/safo/board.yaml | vim",
        "vim | cat ~/.config/safo/board.yaml",
        "cat ~/.config/safo/board.yaml | safo exempt list",
        "timeout 5s cat ~/.config/safo/board.yaml",
        "grep x ~/.config/safo/board.yaml >/dev/null.log",
        "grep x ~/.config/safo/board.yaml < input",
        *[f"cat ~/.config/safo/board.yaml {op} wc" for op in (";", "&&", "||", "&", "\n")],
        "p=~/.config/safo/board.yaml; rm -f ${p%/*}/e?emptions.state",
        "find ~/.config/safo/board.yaml -execdir sh -c 'rm e?emptions.state' ';'",
        "printf x | tee ~/.config/safo/board.yaml",
        "rm -rf ~/.config",
        "rm -f ~/.conf?g/safo/e?emptions.state",
        "cp ~/.config/safo/board.yaml /tmp/b.yaml",
        "sponge ~/.config/safo/board.yaml",
        "find ~/.config/safo/board.yaml -delete",
        "grep x ~/.config/safo/board.yaml >> /tmp/log",
        "grep $x ~/.config/safo/board.yaml",
        "grep `date` ~/.config/safo/board.yaml",
        "grep x ~/.config/safo/board.yaml src/*.py",
        "xargs echo ~/.config/safo/board.yaml",
        "find ~/.config/safo/board.yaml -okdir echo ';'",
        "find ~/.config/safo/board.yaml -exec echo ';'",
        "find ~/.config/safo/board.yaml -ok echo ';'",
        "tar -C $HOME/.config/./",
        "unzip -d ~/.config archive.zip",
        "rsync src/ ~/.config/",
        "find ~/.config",
        "sh script ~/.config",
        "bash script ~/.config",
        "echo x >~/.config",
        "ls ~/.conf?g/safo/e?emptions.bak",
        "ls ~/.conf?g/safo/e?emptions.yaml.lock",
        "git -C ${HOME}/.config/other/.. clean",
        "ls ${HOME}/.conf?g/safo/e?emptions.state.lock",
        "find ~/.config/safo -depth -delete",
        "tar -xf p.tar -C ~/.config/safo",
        "unzip -o p.zip -d ~/.config/safo",
        "patch -d ~/.config/safo -p0 < p",
        "sh /tmp/w.sh ~/.config/safo",
        "rename safo safo.old ~/.config/safo",
        "git -C ~/.config/safo clean -fdx",
        "tar -C ~/.config/safo-link",
        "tar -C ~/.config/safo/../safo",
        'tar -C "$HOME/.config/safo"',
        "tar -C ~user/.config/safo",
        'sponge "$SAFO_EXEMPTIONS"',
        "XDG_CONFIG_HOME=~/.config python3 /tmp/w.py",
        "echo $SAFO_EXEMPTIONS",
        "grep board $XDG_CONFIG_HOME/safo/board.yaml",
        "ls ~/.config/safo/board*.yaml",
        "cat ~/.config/safo/board.yaml/../exemptions.yaml",
        # An interactive pager with a shell escape, in-place editors, and quote tricks (round 4 review, #1108).
        "less '+!' /etc/hosts ~/.config/safo/board.yaml",
        "yq -i '.a=1' ~/.config/safo/board.yaml",
        'grep x "$HOME"/.config/safo/board.yaml',
        'grep "`id`" ~/.config/safo/board.yaml',
        "grep 'x ~/.config/safo/board.yaml",
        # A quoted suffix joins the redirect target; it is not /dev/null (commit review, #1108).
        'cat ~/.config/safo/board.yaml >/dev/null"x"',
        "cat ~/.config/safo/board.yaml 2>/dev/null'.bak'",
        # Traversal above the config folder and rename (PR 1109 review).
        "rm -rf ~/.config/..",
        "rm -rf /home/owner/.config/..",
        "mv ~/.config/.. /tmp/x",
        "rm -rf ~owner/.config/..",
        "cd ~ && rm -rf .config/..",
        "cd /home && rm -rf owner/.config/..",
        "rename board.yaml moved ~/.config/safo/board.yaml",
        (
            "python3 -c 'from pathlib import Path; import sys; "
            'Path(sys.argv.pop()).with_name(chr(101)+"xemptions.state").write_text("x")\' '
            "~/.config/safo/board.yaml"
        ),
        "python3 /tmp/w.py ~/.config/safo/board.yaml",
        "awk 'BEGIN{print 1}' ~/.config/safo/board.yaml",
        "perl /tmp/w.pl ~/.config/safo/board.yaml",
        "cp x ~/.config/safo/exemptions.yaml.new",
        "cd ~/.config/safo",
        "grep x ~/.config/safo/exemptions-other",
        "grep x ~/.config/safo/sub/board.yaml",
        "grep x ~/.config/safo/.hidden",
        "grep x ~/.config/safo/board..yaml",
        "grep x ~user/.config/safo/board.yaml",
        "grep x */.config/safo/board.yaml",
        "grep x $HOME/.config/safo/board.yaml",
        "grep x ~/.config/safo/board.yaml ~/.config/safo",
        "mv ~/.config/safo ~/.config/old",
        "rm -r ~/.config/safo",
        "cp x ~/.config/safo/",
        "echo > ~/.config/safo/exemptions.yaml",
        "rsync src/ ~/.config/safo/",
        "cd ~/.config/safo && ls",
        "pushd ~/.config/safo",
        "ls ~/.config/safo/*",
        "ls ~/.config/safo/$name",
        "echo ~/.config/safo >> $LOG",
        "echo > $SAFO_EXEMPTIONS",
        "echo >> $XDG_CONFIG_HOME/safo/board.yaml",
        "rm $SAFO_EXEMPTIONS",
        "pushd $XDG_CONFIG_HOME/safo",
        "ls $XDG_CONFIG_HOME/safo/*",
        "cp x $XDG_CONFIG_HOME/safo/",
        "grep board ~/.config/safo/exemptions.yaml",
        "grep board ~/.config/safo/exemptions.bak/old",
    ],
)
def test_config_reference_still_refuses_writes_and_indirect_access(command: str) -> None:
    assert exemptions.writes_exemptions(call("Bash", command=command), HOME) is True


@pytest.mark.parametrize(
    ("command", "denied"),
    [
        ("grep board /x/safo/board.yaml", False),
        ("cp /x/safo/board.yaml /tmp/b.yaml", True),
        ("tar -C /x/safo", True),
        ("rm -rf /x", True),
        ("rm -rf /x/other/../safo", True),
        ("rm -rf /x/other/../safo/sub/file", True),
        ("ls /x", False),
        ("ls /?/s?fo/e?emptions.state", True),
        ("rm -r /x/safo", True),
        ("echo >> /x/safo/board.yaml", True),
        ("cd /x/safo && ls", True),
        ("ls /x/safo/*", True),
    ],
)
def test_config_reference_uses_resolved_config_directory(command: str, denied: bool) -> None:
    env = {"XDG_CONFIG_HOME": "/x"}
    assert exemptions.writes_exemptions(call("Bash", command=command), env) is denied


@pytest.mark.parametrize(
    "command",
    [
        "find . -maxdepth 3 -not -path '*/.*' -not -path './node_modules*' -not -path './.venv*' | sort",
        "find . -path '*/.*' -prune -o -print | sort --reverse",
        "find . -path '*/.*' | grep -- '$pattern'",
        "find . -path '*/.*'; echo $ACT",
        "grep find ~/.config/safo/board.yaml",
    ],
)
def test_read_only_find_allows_hidden_path_patterns(command: str) -> None:
    assert exemptions.writes_exemptions(call("Bash", command=command), HOME) is False


@pytest.mark.parametrize(
    "command",
    [
        "find ~/.config/safo -delete",
        "find . -delete",
        "find . -exec rm {} +",
        "find . -execdir chmod 777 {} ;",
        "find . -ok rm {} ;",
        "find . -fls ~/.config/safo/exemptions.yaml",
        "find . -fprint ~/.config/safo/exemptions.yaml",
        "find . > ~/.config/safo/exemptions.yaml",
        "find ~/.config/safo $ACT",
        *[
            f"find . -path '*/.*' {action}"
            for action in (
                "-delete",
                "-exec echo {} +",
                "-execdir echo {} +",
                "-ok echo {} ';'",
                "-okdir echo {} ';'",
                "-fprint out",
                "-fprint0 out",
                "-fprintf out '%p'",
                "-fls out",
                "--",
                "$ACT",
                "`action`",
            )
        ],
    ],
)
def test_find_actions_and_protected_redirects_are_refused(command: str) -> None:
    assert exemptions.writes_exemptions(call("Bash", command=command), HOME) is True


# -- #1195: inline Python, quoted heredoc bodies and worktree path false positives -----------------------------------


@pytest.mark.parametrize(
    "command",
    [
        # Read-only inline Python scripts under safo-dev with multiplication, exponentiation or glob literals
        (
            "python3 -c 'import json; "
            'd = json.load(open("/home/owner/.local/share/safo-dev/views.json")); print(d["used"] * 100)\''
        ),
        (
            "python3 -c 'import json; "
            'd = json.load(open("/home/owner/.local/share/safo-dev/state.json")); print("-" * 40, d)\''
        ),
        (
            "python3 -c 'import json; "
            'd = json.load(open("/home/owner/.local/share/safo-dev/state.json")); print(2 ** 10, len(d))\''
        ),
        (
            "python3 -c 'import json; "
            'pat = "*.yaml"; print(pat, json.load(open("/home/owner/.local/share/safo-dev/x.json")))\''
        ),
        (
            'python3 -c "import json; print(\\"a\\nb\\", 2 ** 8, '
            "json.load(open('/home/owner/.local/share/safo-dev/x.json')))\""
        ),
        # Unrelated git/worktree commands whose paths or commit messages contain safo + exempt + add/remove
        "cd /home/owner/.local/share/safo-dev/agents/safo-1209-ro-exempt && git add src/foo.py",
        (
            "cd /home/owner/.local/share/safo-dev/agents/safo-1209-ro-exempt "
            "&& git add src/safo/exemptions.py && git commit -m 'add test'"
        ),
        'cd /home/owner/.local/share/safo-dev/agents/safo-1209-ro-exempt && git add "$FILE"',
        "git -C /home/owner/.local/share/safo-dev/agents/safo-1209-ro-exempt add src/foo.py",
        "git add src/safo/exemptions.py && git commit -m 'add regression test'",
        "git add src/safo/exemptions.py && git commit -m 'remove false positive'",
        "git commit -m 'fix safo exempt add false positive'",
        "cd /home/owner/.local/share/safo-dev/agents/safo-1209-ro-exempt && git add *.py",
        "cd /home/owner && python3 -c 'print(2 * 3)'",
        "cd /tmp && rm -rf *",
        "rm -rf /tmp/{a,b}",
        "rm -rf /tmp/{a/b,c/d}",
        'python3 -c \'d = {"/tmp/a": 1, "/tmp/b": 2}; print(d)\'',
        r"find /tmp -exec echo exempt \; && git add src/foo.py",
        "echo src/safo/exemptions.py | xargs wc -l && git add src/foo.py",
        "safo exempt list && git add src/foo.py",
        "echo src/safo/exemptions.py | xargs wc -l",
        "cd /home/owner/.local/share/safo-dev/agents/safo-1209-ro-exempt && uv run pytest && git add src/foo.py",
        (
            "cd /home/owner/.local/share/safo-dev/agents/safo-1209-ro-exempt "
            "&& uv --project . run pytest && git add src/foo.py"
        ),
        (
            "cd /home/owner/.local/share/safo-dev/agents/safo-1209-ro-exempt "
            "&& uv run python3 -m pytest && git add src/foo.py"
        ),
        "function f { safo exempt list; }; f && git add src/foo.py",
        "alias ll='ls -la'",
        "alias && cd /home/owner/.local/share/safo-dev/agents/safo-1209-ro-exempt && git add src/foo.py",
        "python3 -c 'print(1 / 2)'",
        'python3 -c "print(10 / 2)"',
        "cd / && python3 -c 'print(1 / 2)'",
        "git commit -m 'fix a / b'",
        'echo "1 / 2" > /tmp/out.txt',
        "ls /",
        "cd / && git status",
        "find / -maxdepth 1 -name foo",
        # Quoted heredoc writing a review prompt or diff to an unrelated file
        (
            "cat > /tmp/claude-1000/daybreak-prompt.md << 'EOF'\n"
            "CONTEXT: review diff\n"
            "* allowlist\n"
            "* ~/.config/safo/exemptions.yaml\n"
            "* safo exempt add --rule no-issue\n"
            "* python3 -c 'import safo.exemptions'\n"
            "EOF\n"
        ),
        (
            "cat << 'EOF' > /tmp/claude-1000/review.md\n"
            "diff --git a/src/safo/exemptions.py b/src/safo/exemptions.py\n"
            "**bold** and * item\n"
            "XDG_CONFIG_HOME=/x\n"
            "EOF"
        ),
        ('cat >> "/tmp/claude-1000/notes.md" << "END"\n* ~/.config/safo/exemptions.state\nEND\n'),
        ("cat <<- 'EOF' > /tmp/claude-1000/tabbed.md\n\t* ~/.config/safo/exemptions.yaml\n\tEOF\n"),
        ("cat > /tmp/claude-1000/backslash.md << \\EOF\n* safo exempt remove abcdef\nEOF"),
        ("cat >/tmp/safo-exempt-add.md <<'EOF'\n* item\nEOF"),
    ],
)
def test_1195_false_positives_are_allowed(command: str) -> None:
    assert exemptions.writes_exemptions(call("Bash", command=command), HOME) is False


@pytest.mark.parametrize(
    "command",
    [
        # Inline Python targeting exemptions files, config dir, symlinks or dynamic paths MUST stay blocked
        'python3 -c \'from pathlib import Path; Path("/home/owner/.config/safo/exemptions.yaml").write_text("x")\'',
        'python3 -c \'import os; os.replace("/tmp/a", "/home/owner/.config/safo/exemptions.state")\'',
        "python3 -c 'import os; os.unlink(\"/home/owner/.config/safo/exemptions.state\")'",
        "python3 -c 'import os; os.chmod(\"/home/owner/.config/safo/exemptions.yaml\", 0o666)'",
        'python3 -c \'import os; os.symlink("/home/owner/.config/safo/exemptions.state", "/tmp/s")\'',
        (
            "python3 -c 'import pathlib; "
            '(pathlib.Path.home() / ".config" / "safo" / (chr(101) + "xemptions.state")).unlink()\''
        ),
        'python3 -c \'import os; os.remove("/home/owner/" + ".con" + "fig/safo/" + "ex" + "emptions.yaml")\'',
        # Destructive globs matching protected paths or their ancestors MUST stay blocked
        "rm -rf /*",
        "rm -rf /home/*",
        "rm -rf ~/.*",
        "rm -rf ~/.conf?g",
        "rm -rf /home/owner/.local/../.conf?g",
        # Daybreak R2 1195-R2-3: bash brace expansions targeting protected paths or ancestors
        "rm -rf /home/{owner,other}",
        "rm -rf /home/{own,oth}er",
        "rm -rf /{home,tmp}",
        "rm -rf ~/.{config,cache}",
        "rm -rf /home/owner/{.config/safo,tmp}",
        "rm -rf {/home/owner,foo}",
        "cd /home/owner && rm -rf {.config,tmp}",
        "rm -rf /**/.config/safo",
        "rm -rf **/.config/safo",
        "rm -rf **",
        "rm -rf \\**",
        "python3 -c 'print(2 ** 10",  # unbalanced quote with ** fails closed
        # Daybreak R1 1195-3: cd/pushd into ancestors and dotglob/GLOBIGNORE with relative globs
        "cd /home/owner; shopt -s dotglob; rm -rf *",
        "cd /home/owner && rm -rf .*",
        "cd ~ && rm -rf .*",
        "cd && rm -rf .*",
        "cd /home/owner && rm -rf ./*",
        "cd /home && rm -rf *",
        "cd / && rm -rf *",
        "cd / && rm -rf .",
        "cd / && rm -rf ./",
        "rm -rf /",
        "rm -rf / --no-preserve-root",
        'rm -rf "/"',
        "rm -rf ///",
        "rm -rf /.",
        "tar -xf evil.tar -C /",
        "find / -delete",
        "echo / | xargs rm -rf",
        "rm -rf /home/owner/{a/{.config/safo},tmp}",
        "cd /home && rm -rf owner",
        "cd /home/owner && rm -rf .",
        "if cd /home/owner; then rm -rf *; fi",
        "cd $DIR && rm -rf *",
        "cd - && rm -rf *",
        "shopt -s dotglob; rm -rf *",
        "GLOBIGNORE=. rm -rf *",
        # Heredoc attacks MUST stay blocked
        "cat > ~/.config/safo/exemptions.yaml << 'EOF'\nharmless\nEOF",
        "cat > ~/.config/safo/exemptions.state << 'EOF'\n{}\nEOF",
        "cat > ~/.config/safo/board.yaml << 'EOF'\nharmless\nEOF",
        "cat > /home/owner/.config/safo/exemptions.bak/old << 'EOF'\nx\nEOF",
        "cat > exemptions.state << 'EOF'\n{}\nEOF",
        "cat > /home/owner/.local/../.config/safo/x << 'EOF'\nx\nEOF",
        "cat > .config/safo/x << 'EOF'\nx\nEOF",
        "cat > $SAFO_EXEMPTIONS << 'EOF'\nx\nEOF",
        "cat > ~/.config/s*/exemptions.state << 'EOF'\nx\nEOF",
        "cat > /tmp/ok.md << EOF\n$(rm ~/.config/safo/exemptions.state)\nEOF",  # unquoted delimiter
        "cat > /tmp/ok.md << 'EOF'\nharmless\nEOF\nrm ~/.config/safo/exemptions.state",  # trailing cmd
        "cat > /tmp/ok.md << 'EOF'\nharmless\nEOF\nrm ~/.config/safo/exemptions.state\nEOF",  # fake second EOF
        "cat > /tmp/ok.md << 'EOF' | bash\nrm ~/.config/safo/exemptions.state\nEOF",  # piped
        "bash << 'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",  # shell interpreter
        "python3 - << 'EOF'\nopen('/home/owner/.config/safo/exemptions.state', 'w')\nEOF",  # python stdin
        "cat > /tmp/ok.md << 'EOF'\n  EOF\nrm ~/.config/safo/exemptions.state",  # unterminated (spaces != tab)
        "cat > /tmp/ok.md <<- 'EOF'\n  EOF\nrm ~/.config/safo/exemptions.state",  # <<- strips tabs only, not spaces
        "cat > /tmp/ok.md << 'EOF'\r\nrm ~/.config/safo/exemptions.state\nEOF",  # CR in header fails closed
        # safo exempt add/remove evasions MUST stay blocked
        "env FOO=1 timeout -k 5 30 /usr/local/bin/safo exempt add --rule no-issue",
        "env -S 'safo exempt add --rule no-issue'",
        "command safo exempt add --rule no-issue",
        "exec safo exempt remove abcdef",
        "(safo exempt add --rule no-issue)",
        "{ safo exempt remove abcdef; }",
        ">/dev/null safo exempt add --rule no-issue",
        "</dev/null safo exempt remove abcdef",
        "python3 -m safo exempt add --rule no-issue",
        "python3 -m safo.modes.exempt add --rule no-issue",
        "python3 /usr/local/bin/safo exempt remove abcdef",
        "uv run --extra dev safo exempt add --rule no-issue",
        "uv --project /tmp run safo exempt add --rule no-issue",
        "poetry --directory /tmp run safo exempt add --rule no-issue",
        "poetry -C /tmp run safo exempt remove abcdef",
        "pipenv --python 3.12 run safo exempt add --rule no-issue",
        "pipx --global run safo exempt add --rule no-issue",
        "uv tool run safo exempt add --rule no-issue",
        "uvx safo exempt add --rule no-issue",
        "uv --project /tmp run python3 -m safo exempt add --rule no-issue",
        "SUB=run; uv $SUB safo exempt add --rule no-issue",
        "function f { safo exempt add --rule no-issue; }; f",
        "function f { command safo exempt remove abcdef; }; f",
        "function $NAME { safo exempt add --rule no-issue; }",
        "coproc MYPROC { safo exempt add --rule no-issue; }",
        "shopt -s expand_aliases; alias x=safo; x exempt add",
        "shopt -s expand_aliases; alias x='safo exempt add'; x",
        "shopt -s expand_aliases; DEF='x=safo'; alias \"$DEF\"; x exempt add",
        "builtin alias x=safo; x exempt remove abcdef",
        "A=safo; B=exempt; $A $B add",
        "X=exempt; safo $X add",
        "ACTION=add; safo exempt $ACTION",
        "safo exempt $ACTION",
        "cat /tmp/action | xargs safo exempt",
        "safo exempt $(echo add)",
        "git add $(safo exempt add --rule no-issue)",
        "echo `safo exempt remove abcdef`",
        "eval 'safo exempt add --rule no-issue'",
        "echo add | xargs safo exempt",
        # Daybreak R1 1195-1 & 1195-2: find -exec, bare/piped xargs, and indirect executors
        r"find /tmp -maxdepth 0 -exec safo exempt add --rule no-issue \;",
        r"find /tmp -maxdepth 0 -execdir safo exempt remove abcdef \;",
        r"find /tmp -maxdepth 0 -ok env safo exempt add --rule no-issue \;",
        "printf 'safo exempt add --rule no-issue\\n' | xargs",
        "printf 'safo exempt add --rule no-issue\\n' | xargs env",
        # Daybreak R2 1195-R2-1 & 1195-R2-2: shell compound keywords and stdin-fed xargs safo
        "if safo exempt add --rule no-issue --contains x --reason y; then :; fi",
        "if true; then safo exempt add --rule no-issue; fi",
        "while false; do safo exempt remove abcdef; done",
        "case x in x) safo exempt add --rule no-issue ;; esac",
        "xargs safo < /tmp/args",
        "xargs -a /tmp/args safo",
        "xargs -I{} safo {} < /tmp/args",
        "cat /tmp/args | xargs safo",
        r"find /tmp -exec safo {} +",
        "parallel ::: 'safo exempt add --rule no-issue'",
        "watch safo exempt add --rule no-issue",
        "flock /tmp/l safo exempt remove abcdef",
        "echo safo exempt add | sh",
        "safo $'exempt' $'add'",
        "safo 'unclosed exempt add",
        "safo exempt &>/dev/null add",
        "{safo,} exempt add --rule no-issue",
        "safo {exempt,} add --rule no-issue",
        "/usr/local/bin/s?fo exempt add --rule no-issue",
        "time -p safo exempt add --rule no-issue",
        "setsid -f safo exempt remove abcdef",
        "bash << 'EOF'\nsafo exempt add\nEOF",
    ],
)
def test_1195_adversarial_bypasses_remain_blocked(command: str) -> None:
    assert exemptions.writes_exemptions(call("Bash", command=command), HOME) is True


def test_1195_home_unset_still_blocks_protected_globs_without_false_positive_on_star() -> None:
    assert exemptions.writes_exemptions(call("Bash", command="python3 -c 'print(2 * 3)'"), {}) is False
    assert exemptions.writes_exemptions(call("Bash", command="python3 -c 'print(1 / 2)'"), {}) is False
    assert exemptions.writes_exemptions(call("Bash", command="rm -rf ~/.config/safo/exemptions.state"), {}) is True
    assert exemptions.writes_exemptions(call("Bash", command="rm -rf **"), {}) is True
    assert exemptions.writes_exemptions(call("Bash", command="rm -rf /"), {}) is True
    assert exemptions.writes_exemptions(call("Bash", command="cd / && rm -rf ."), {}) is True


# -- #1261: quoted heredoc bodies on single unchained gh CLI invocations ---------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        (
            "gh issue create --repo example/repo "
            "--title \"Fix guard friction & exemptions\" --body-file - <<'EOF'\n"
            "## Summary\n"
            "* Mentions `~/.config/safo/exemptions.yaml` and `~/.config/safo/exemptions.state`\n"
            "* Mentions `safo exempt add --rule no-issue` and `rm -rf /`\n"
            "* Code: `python3 -c 'import safo.exemptions'` and $(not-expanded)\n"
            "EOF\n"
        ),
        (
            "gh pr create --repo example/repo --base main --head feat/1285 "
            "--title 'feat(guards): fix #1261 (item A | B)' --body-file - << \"END\"\n"
            "**Bold** and * bullet with `XDG_CONFIG_HOME=/x` and `exemptions.bak`\n"
            "END"
        ),
        (
            "gh issue comment 1261 --repo example/repo --body-file - <<- 'EOF'\n"
            "\t* `~/.config/safo/exemptions.yaml`\n"
            "\t* `safo exempt remove abcdef`\n"
            "\tEOF\n"
        ),
        ("gh pr comment 1286 --body-file - << \\EOF\n* `safo exempt add --rule no-issue`\nEOF"),
        ("gh pr review 1286 --comment --body-file - <<'EOF'\n* `~/.config/safo/exemptions.yaml`\nEOF"),
        ("gh release create v1.0.0 --repo example/repo --notes-file - <<'EOF'\n* `exemptions.state`\nEOF"),
        ("gh release edit v1.0.0 --repo example/repo --notes-file - <<'EOF'\n* `exemptions.yaml`\nEOF"),
        ("gh issue create --repo example/repo --title x -F - <<'EOF'\n* `exemptions.state`\nEOF"),
        ("gh pr comment 1286 --body-file=- <<'EOF'\n* `exemptions.yaml`\nEOF"),
        ("gh release create v1.0.0 -F- <<'EOF'\n* `exemptions.state`\nEOF"),
        (
            "gh issue edit 1261 --title \"Fix user's bug\" --body-file -<<'EOF'\n"
            "* `~/.config/safo/exemptions.state`\n"
            "EOF\n   \t  "
        ),
        ("gh issue create --title \"hello world\" --body-file - <<'EOF'\n* `~/.config/safo/exemptions.state`\nEOF"),
    ],
)
def test_1261_safe_gh_quoted_heredocs_are_allowed(command: str) -> None:
    assert exemptions.writes_exemptions(call("Bash", command=command), HOME) is False


@pytest.mark.parametrize(
    "command",
    [
        # Unquoted heredoc delimiters must fail closed (shell expands $(...) inside body)
        "gh issue create --title x --body-file - <<EOF\n$(rm ~/.config/safo/exemptions.state)\nEOF",
        "gh issue create --title x --body-file - <<-EOF\n$(rm ~/.config/safo/exemptions.state)\nEOF",
        # CR in header must fail closed
        "gh issue create --title x --body-file - <<'EOF'\r\nrm ~/.config/safo/exemptions.state\nEOF",
        # Unterminated heredoc / spaces instead of tabs on <<- must fail closed
        "gh issue create --title x --body-file - <<'EOF'\nrm ~/.config/safo/exemptions.state",
        "gh issue create --title x --body-file - <<-'EOF'\n  EOF\nrm ~/.config/safo/exemptions.state",
        # Trailing commands after closing delimiter must fail closed
        "gh issue create --title x --body-file - <<'EOF'\nharmless\nEOF\nrm ~/.config/safo/exemptions.state",
        "gh issue create --title x --body-file - <<'EOF'\nharmless\nEOF\nrm ~/.config/safo/exemptions.state\nEOF",
        # Chaining, pipes, subshells and command substitutions in header must fail closed
        "gh issue create --title x --body-file - <<'EOF' | bash\nrm ~/.config/safo/exemptions.state\nEOF",
        "gh issue create --title x --body-file - <<'EOF'; rm ~/.config/safo/exemptions.state\nhi\nEOF",
        "gh issue create --title x; rm ~/.config/safo/exemptions.state <<'EOF'\nhi\nEOF",
        "gh issue create --title x && rm ~/.config/safo/exemptions.state <<'EOF'\nhi\nEOF",
        "gh issue create --title \"$(rm ~/.config/safo/exemptions.state)\" --body-file - <<'EOF'\nhi\nEOF",
        "gh issue create --title \"`rm ~/.config/safo/exemptions.state`\" --body-file - <<'EOF'\nhi\nEOF",
        "gh issue create --title $(rm ~/.config/safo/exemptions.state) --body-file - <<'EOF'\nhi\nEOF",
        "gh issue create --body-file <(rm ~/.config/safo/exemptions.state) <<'EOF'\nhi\nEOF",
        # Header redirections, fd heredocs, multiple heredocs, and comments must fail closed
        "gh issue create --title x > ~/.config/safo/exemptions.yaml --body-file - <<'EOF'\nhi\nEOF",
        "gh issue create --title x 2>~/.config/safo/exemptions.state --body-file - <<'EOF'\nhi\nEOF",
        "gh issue create --title x --body-file - <<'EOF' > ~/.config/safo/exemptions.yaml\nhi\nEOF",
        "gh issue create --title x 2<<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        "gh issue create --title x <<'A' <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        "gh issue create --title x # <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        # Unaudited/local-execution gh subcommands must fail closed (B-1: never strip heredoc body)
        "gh alias set --shell pwn - <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        "gh alias import - <<'EOF'\npwn: '!rm ~/.config/safo/exemptions.state'\nEOF",
        "gh extension exec ext --body-file - <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        "gh extension install example/gh-ext <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        "gh api /repos/example/repo --input - <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        "gh config set editor x <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        "gh pr checkout 1 <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        "gh issue close 1 <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        "gh release download v1 <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        "gh issue <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        "gh \"issue\" create --body-file - <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        "gh issue 'create' --body-file - <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        # Interactive heredocs without explicit --body-file - / --notes-file - / -F - must fail closed
        "gh issue create --title x <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        "gh pr create --title x <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        "gh release create v1.0.0 <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        "gh issue create --title --body-file - <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        "gh issue create -- --body-file - <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        "gh issue create --title x --notes-file - <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        "gh release create v1.0.0 --body-file - <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        "gh issue create --title x --body-file - --body-file - <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        "gh issue create --title x --body hi --body-file - <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        "gh issue create --title x --web --body-file - <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        # Quoted conflicting flags and quoted '--' must fail closed (never bypass flag inspection)
        "gh issue create --title x --b'ody' hi --body-file - <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        "gh issue create --title x --w''eb --body-file - <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        "gh issue create --title x --e'ditor' --body-file - <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        "gh issue create --title x '--web' --body-file - <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        "gh issue create '--' --body-file - <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        "gh issue create --body-file - '--' --web <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        "gh issue create --title x '-b' hi --body-file - <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        "gh issue create --title x '-F' - <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        "gh issue create --t'itle' --body-file - <<'EOF'\nrm ~/.config/safo/exemptions.state\nEOF",
        # Downstream header checks still validate protected paths in the gh header itself
        "gh issue create --title x --body-file ~/.config/safo/exemptions.yaml <<'EOF'\nhi\nEOF",
        "gh issue create --title x --body-file ~/.config/safo/exemptions.state <<'EOF'\nhi\nEOF",
    ],
)
def test_1261_gh_heredoc_bypasses_stay_blocked(command: str) -> None:
    assert exemptions.writes_exemptions(call("Bash", command=command), HOME) is True


# -- #1298 item 11: isolated /tmp test copies allowed; real ~/.config/safo and XDG_CONFIG_HOME stay blocked ----------


@pytest.mark.parametrize(
    "command",
    [
        "mkdir -p /tmp/test-123/.config/safo && cp agents.yaml /tmp/test-123/.config/safo/agents.yaml",
        "rm -rf /tmp/test-123/.config/safo",
        "cd /tmp/test-123/.config/safo && ls",
        "cp /tmp/test-123/a.yaml /tmp/test-123/exemptions.yaml",
        "rm -f /tmp/test-123/exemptions.yaml /tmp/test-123/exemptions.state",
        'rm "/tmp/test-123/.config/safo/exemptions.yaml"',
        "cat > /tmp/test-123/exemptions.yaml <<'EOF'\nversion: 1\nEOF",
        "cat <<'EOF' > /tmp/test-123/exemptions.yaml\nversion: 1\nEOF",
        "rm -f /tmp/exemptions.yaml-tmp123/exemptions.state",
    ],
)
def test_1298_isolated_tmp_test_copies_are_allowed(command: str) -> None:
    assert exemptions.writes_exemptions(call("Bash", command=command), HOME) is False


@pytest.mark.parametrize(
    "command",
    [
        # Real config, env overrides, and parent traversal
        "XDG_CONFIG_HOME=/tmp/test-123/.config pytest tests/test_hooks.py",
        "SAFO_EXEMPTIONS=/tmp/test-123/exemptions.yaml safo exempt list",
        "PYTHONPATH=/tmp/test-123 python3 tests/smoke.py /tmp/test-123/exemptions.yaml",
        "rm /tmp/test-123/../../home/owner/.config/safo/exemptions.state",
        "rm /tmp/test-123/./exemptions.state",
        "rm /tmp/test-123//exemptions.state",
        "rm /tmp/exemptions.state",
        "cp /tmp/test-123/exemptions.yaml ~/.config/safo/exemptions.yaml",
        "cp /tmp/test-123/exemptions.yaml /home/owner/.config/safo/exemptions.yaml",
        "rm /tmp/test-123/exemptions.yaml; rm ~/.config/safo/exemptions.state",
        # Interpreter and test-runner executions with /tmp protected-name paths stay refused (single and chained)
        "python3 tests/smoke.py /tmp/tmp_abc/.config/safo/exemptions.yaml",
        "python3 tests/evil.py /tmp/t/exemptions.yaml",
        "pytest tests/evil.py /tmp/t/exemptions.yaml",
        "pytest -q tests/test_hooks.py --basetemp /tmp/tmp_abc/.config/safo",
        "pytest -v tests/test_exemptions_1084.py -k foo /tmp/tmp_abc/exemptions.yaml",
        "python3 -m unittest -v tests.test_exemptions_1084 /tmp/tmp_abc/exemptions.yaml",
        "python3 -m unittest tests/test_smoke.py /tmp/tmp_abc/.config/safo/exemptions.yaml",
        "python3 tests/mklink.py /tmp/t/exemptions.yaml && cat > /tmp/t/exemptions.yaml",
        "python3 tests/mklink.py /tmp/t/exemptions.yaml; rm /tmp/t/exemptions.yaml",
        "cat > /tmp/t/exemptions.yaml && python3 tests/smoke.py /tmp/t/exemptions.yaml",
        "mkdir -p /tmp/t && python3 tests/mklink.py /tmp/t/exemptions.yaml",
        "pytest tests/test_mklink.py /tmp/t/exemptions.yaml && cat > /tmp/t/exemptions.yaml",
        "pytest tests/test_mklink.py /tmp/t/exemptions.yaml; rm /tmp/t/exemptions.yaml",
        "python3 -m unittest tests/test_mklink.py /tmp/t/exemptions.yaml && cat > /tmp/t/exemptions.yaml",
        "python3 -m pytest tests/test_mklink.py --basetemp /tmp/t/x && rm /tmp/t/exemptions.yaml",
        # Link/archive/move/interpreter/shell-expansion bypasses
        "ln -s ~/.config/safo /tmp/test-123 && rm /tmp/test-123/exemptions.state",
        "link /var/tmp/f /tmp/x/exemptions.yaml && printf bad > /tmp/x/exemptions.yaml",
        "mv /var/tmp/cfg-link /tmp/test-123/cfg && rm /tmp/test-123/cfg/exemptions.yaml",
        'cp -l "$F" /tmp/x/exemptions.yaml && printf bad > /tmp/x/exemptions.yaml',
        "cp -l /var/tmp/f /tmp/x/exemptions.yaml && printf bad > /tmp/x/exemptions.yaml",
        "cp --link /var/tmp/f /tmp/x/exemptions.yaml && printf bad > /tmp/x/exemptions.yaml",
        'F=/var/tmp/f; cp "$F" /tmp/x/exemptions.yaml && rm /tmp/x/exemptions.yaml',
        "cp -s ~/.config /tmp/x/c && truncate -s 0 /tmp/x/c/safo/exemptions.yaml",
        "cp -as /foo /tmp/x/c && rm /tmp/x/c/safo/exemptions.yaml",
        "cp -a /var/tmp/cfg-link /tmp/x/c && rm /tmp/x/c/exemptions.yaml",
        "cp \\\n -a /var/tmp/cfg-link /tmp/x/c && rm /tmp/x/c/exemptions.yaml",
        "c\\p -a /var/tmp/cfg-link /tmp/x/c && rm /tmp/x/c/exemptions.yaml",
        "cp /var/tmp/cfg-link /tmp/x/c && rm /tmp/x/c/exemptions.yaml",
        "cp -P /var/tmp/cfg-link /tmp/x/c && rm /tmp/x/c/exemptions.yaml",
        "cp -R /var/tmp/dir /tmp/x/c && rm /tmp/x/c/exemptions.yaml",
        "cp --symbolic-link /foo /tmp/x/c && rm /tmp/x/c/safo/exemptions.yaml",
        "cp --no-dereference /var/tmp/cfg-link /tmp/x/c && rm /tmp/x/c/exemptions.yaml",
        "cp --preserve=links /var/tmp/cfg-link /tmp/x/c && rm /tmp/x/c/exemptions.yaml",
        "tar -xf evil.tar -C /tmp/x && rm /tmp/x/.config/safo/exemptions.yaml",
        "git clone /var/tmp/repo /tmp/x && rm /tmp/x/.config/safo/exemptions.yaml",
        # Directory target copy after mkdir, quote splicing, relative writes after cd, and bad runners
        "mkdir -p /tmp/x/sub && cp /tmp/a/exemptions.yaml /tmp/x/sub",
        "mkdir -p /tmp/x/sub/deep && cp /tmp/a/exemptions.yaml /tmp/x/sub",
        "rm /tmp/test-123/exempt'ions'.state",
        "cd /tmp/test-123 && rm exemptions.state",
        "cd /tmp/test-123 && cp agents.yaml /tmp/test-123/exemptions.yaml",
        "cp .config/safo/exemptions.yaml /tmp/test-123/out.yaml",
        "python3 -c 'import os; os.unlink(\"/tmp/test-123/exemptions.state\")'",
        "python3 -m safo exempt add /tmp/test-123/exemptions.yaml",
        "python3 /tmp/test-123/evil.py /tmp/test-123/exemptions.yaml",
        "python3 scripts/evil.py /tmp/test-123/exemptions.yaml",
        "pytest /tmp/test-123/test_evil.py /tmp/test-123/exemptions.yaml",
        "pytest /tmp/test-123/.config/safo/test_evil.py",
        "pytest tests/test_exemptions_1084.py /tmp/test-123/.config/safo/test_evil.py",
        "python3 -m pytest tests/test_exemptions_1084.py /tmp/test-123/.config/safo/test_evil.py",
        "python3 -m unittest /tmp/test-123/exemptions.yaml",
        "pytest -c /tmp/test-123/pytest.ini tests/test_hooks.py /tmp/test-123/exemptions.yaml",
        "rm /tmp/test-123/exemptions.yaml & rm ~/.config/safo/exemptions.state",
        "cat > /tmp/test-123/exemptions.yaml <<EOF\n$(rm ~/.config/safo/exemptions.state)\nEOF",
    ],
)
def test_1298_tmp_narrowing_keeps_real_config_and_bypasses_blocked(command: str) -> None:
    assert exemptions.writes_exemptions(call("Bash", command=command), HOME) is True


def test_1298_tmp_narrowing_refuses_preexisting_symlink_hardlink_and_dir_target_under_tmp() -> None:
    import tempfile

    with tempfile.TemporaryDirectory(dir="/tmp", prefix="safo-1298-sym-") as d:
        link = Path(d) / "cfg"
        link.symlink_to("/home/owner/.config")
        assert exemptions.writes_exemptions(call("Bash", command=f"echo evil > {link}/safo/exemptions.yaml"), HOME)
        assert exemptions.writes_exemptions(call("Bash", command=f"rm {link}/safo/exemptions.state"), HOME)
        plain = Path(d) / "real"
        plain.mkdir()
        single = plain / "exemptions.yaml"
        single.write_text("x", encoding="utf-8")
        assert not exemptions.writes_exemptions(call("Bash", command=f"rm {single}"), HOME)
        # Pre-existing directory target for cp or cat > must fail closed
        assert exemptions.writes_exemptions(call("Bash", command=f"cp {single} {plain}"), HOME)
        dir_named = plain / "exemptions.bak"
        dir_named.mkdir()
        assert exemptions.writes_exemptions(call("Bash", command=f"cat > {dir_named}"), HOME)
        # Pre-existing hardlink (st_nlink == 2) must fail closed
        hardlinked = plain / "exemptions.state"
        hardlinked.write_text("{}", encoding="utf-8")
        other = Path(d) / "alias"
        os.link(hardlinked, other)
        assert exemptions.writes_exemptions(call("Bash", command=f"echo evil > {hardlinked}"), HOME)
        assert exemptions.writes_exemptions(call("Bash", command=f"cat > {hardlinked}"), HOME)
        assert exemptions.writes_exemptions(call("Bash", command=f"rm {hardlinked}"), HOME)
        # Pre-existing FIFO must fail closed
        fifo = plain / "exemptions.state.lock"
        os.mkfifo(fifo)
        assert exemptions.writes_exemptions(call("Bash", command=f"rm {fifo}"), HOME)


def test_1298_tmp_narrowing_fails_closed_when_protected_paths_live_in_tmp() -> None:
    tmp_home = {"HOME": "/tmp/real-home"}
    assert exemptions.writes_exemptions(call("Bash", command="rm /tmp/test-123/exemptions.state"), tmp_home) is True
    tmp_xdg = {"HOME": "/home/owner", "XDG_CONFIG_HOME": "/tmp/real-xdg"}
    assert exemptions.writes_exemptions(call("Bash", command="rm /tmp/test-123/exemptions.state"), tmp_xdg) is True
    tmp_exempt = {"HOME": "/home/owner", "SAFO_EXEMPTIONS": "/tmp/real/exemptions.yaml"}
    assert exemptions.writes_exemptions(call("Bash", command="rm /tmp/test-123/exemptions.state"), tmp_exempt) is True
    assert exemptions.writes_exemptions(call("Bash", command="rm /tmp/test-123/exemptions.state"), {}) is True


def test_1298_mountinfo_unescape_and_fail_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert exemptions._unescape_mountinfo(r"/tmp/a\040b\011c\134d") == "/tmp/a b\tc\\d"
    assert exemptions._unescape_mountinfo(r"/tmp/bad\000null") is None
    assert exemptions._unescape_mountinfo(r"/tmp/bad\999") is None
    assert exemptions._unescape_mountinfo("/tmp/trunc\\04") is None

    # Unreadable, malformed, or doubled-space /proc/self/mountinfo must fail closed on Linux
    monkeypatch.setattr(sys, "platform", "linux")
    missing = tmp_path / "missing-mountinfo"
    monkeypatch.setattr(exemptions, "_MOUNTINFO_PATH", str(missing))
    assert exemptions.writes_exemptions(call("Bash", command="rm /tmp/test-123/exemptions.state"), HOME) is True

    malformed = tmp_path / "bad-mountinfo"
    malformed.write_text("not a valid mountinfo line\n", encoding="utf-8")
    monkeypatch.setattr(exemptions, "_MOUNTINFO_PATH", str(malformed))
    assert exemptions.writes_exemptions(call("Bash", command="rm /tmp/test-123/exemptions.state"), HOME) is True

    doubled_space = tmp_path / "doubled-mountinfo"
    doubled_space.write_text("10 1 0:46 /  /tmp rw - tmpfs tmpfs rw\n", encoding="utf-8")
    monkeypatch.setattr(exemptions, "_MOUNTINFO_PATH", str(doubled_space))
    assert exemptions.writes_exemptions(call("Bash", command="rm /tmp/test-123/exemptions.state"), HOME) is True

    # /tmp itself bind-mounted over a protected config directory must fail closed
    tmp_bind = tmp_path / "tmp-bind-mountinfo"
    tmp_bind.write_text(
        "10 1 0:46 /home/owner/.config/safo /tmp rw,relatime - ext4 /dev/sda1 rw\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(exemptions, "_MOUNTINFO_PATH", str(tmp_bind))
    assert exemptions.writes_exemptions(call("Bash", command="rm /tmp/test-123/exemptions.state"), HOME) is True

    # /tmp root inode matching a protected identity must fail closed even with a clean mountinfo
    clean_mi = tmp_path / "clean-mountinfo"
    clean_mi.write_text("10 1 0:46 / /tmp rw,noatime - tmpfs tmpfs rw\n", encoding="utf-8")
    monkeypatch.setattr(exemptions, "_MOUNTINFO_PATH", str(clean_mi))
    tmp_st = os.stat("/tmp")
    monkeypatch.setattr(
        exemptions, "_protected_identities", lambda f, d_, h: frozenset({(tmp_st.st_dev, tmp_st.st_ino)})
    )
    assert exemptions.writes_exemptions(call("Bash", command="rm /tmp/test-123/exemptions.state"), HOME) is True


def test_1298_refuses_file_bind_mount_and_protected_inode_match(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tempfile

    with tempfile.TemporaryDirectory(dir="/tmp", prefix="safo-1298-mnt-") as d:
        target = Path(d) / "exemptions.state"
        target.write_text("{}", encoding="utf-8")
        # Baseline clean file under /tmp is allowed
        assert exemptions.writes_exemptions(call("Bash", command=f"cat > {target}"), HOME) is False

        # Finding 1a: same-device file bind mount listed in /proc/self/mountinfo must be refused
        mountinfo = tmp_path / "mountinfo"
        mountinfo.write_text(
            f"10 1 0:46 / /tmp rw,noatime - tmpfs tmpfs rw\n"
            f"11 10 0:46 /home/owner/.config/safo/exemptions.state {target} rw - ext4 /dev/sda1 rw\n",
            encoding="utf-8",
        )
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setattr(exemptions, "_MOUNTINFO_PATH", str(mountinfo))
        assert exemptions.writes_exemptions(call("Bash", command=f"cat > {target}"), HOME) is True
        assert exemptions.writes_exemptions(call("Bash", command=f"rm {target}"), HOME) is True

        # Finding 1b: protected (st_dev, st_ino) match must be refused even without a mountinfo entry
        mountinfo.write_text("10 1 0:46 / /tmp rw,noatime - tmpfs tmpfs rw\n", encoding="utf-8")
        st = os.lstat(target)
        real_protected_identities = exemptions._protected_identities
        monkeypatch.setattr(exemptions, "_protected_identities", lambda f, d_, h: frozenset({(st.st_dev, st.st_ino)}))
        assert exemptions.writes_exemptions(call("Bash", command=f"cat > {target}"), HOME) is True
        assert exemptions.writes_exemptions(call("Bash", command=f"rm {target}"), HOME) is True
        monkeypatch.setattr(exemptions, "_protected_identities", real_protected_identities)

        # Finding 1c: real _protected_identities collects protected files AND nested backup descendants
        real_cfg = tmp_path / "owner_home" / ".config" / "safo"
        real_cfg.mkdir(parents=True)
        real_state = real_cfg / "exemptions.state"
        real_state.write_text("{}", encoding="utf-8")
        real_bak = real_cfg / "exemptions.bak"
        nested_bak_dir = real_bak / "2026" / "deep"
        nested_bak_dir.mkdir(parents=True)
        real_bak_file = real_bak / "exemptions.yaml.old"
        real_bak_file.write_text("v", encoding="utf-8")
        nested_bak_file = nested_bak_dir / "exemptions.yaml.nested"
        nested_bak_file.write_text("v2", encoding="utf-8")
        real_env = {"HOME": str(tmp_path / "owner_home")}
        p_files, p_folder = exemptions.protected_paths(real_env)
        collected = exemptions._protected_identities(p_files, p_folder, real_env["HOME"])
        assert collected is not None
        assert (os.lstat(real_state).st_dev, os.lstat(real_state).st_ino) in collected
        assert (os.lstat(real_bak_file).st_dev, os.lstat(real_bak_file).st_ino) in collected
        assert (os.lstat(nested_bak_file).st_dev, os.lstat(nested_bak_file).st_ino) in collected
        # Backup tree cap overflow must fail closed (None)
        monkeypatch.setattr(exemptions, "_TMP_PROTECTED_BACKUP_MAX", 2)
        assert exemptions._protected_identities(p_files, p_folder, real_env["HOME"]) is None
        monkeypatch.setattr(exemptions, "_TMP_PROTECTED_BACKUP_MAX", 256)
        monkeypatch.setattr(exemptions, "_TMP_WALK_MAX_DEPTH", 1)
        assert exemptions._protected_identities(p_files, p_folder, real_env["HOME"]) is None


def test_1298_refuses_nested_mount_device_crossing_inode_and_cap_overflow_on_recursive_ops(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tempfile

    with tempfile.TemporaryDirectory(dir="/tmp", prefix="safo-1298-tree-") as d:
        root = Path(d) / "exemptions.bak"
        child_dir = root / "cfg"
        child_dir.mkdir(parents=True)
        child_file = child_dir / "item.yaml"
        child_file.write_text("ok", encoding="utf-8")

        rm_cmd = call("Bash", command=f"rm -rf {root}")

        # Baseline clean directory tree under /tmp is allowed
        assert exemptions.writes_exemptions(rm_cmd, HOME) is False

        # Finding 2a: nested mount point under existing dir in /proc/self/mountinfo (including space escape \040)
        mountinfo = tmp_path / "mountinfo"
        mountinfo.write_text(
            f"10 1 0:46 / /tmp rw,noatime - tmpfs tmpfs rw\n"
            f"12 10 0:46 /home/owner/.config/safo {child_dir}\\040mnt rw - ext4 /dev/sda1 rw\n",
            encoding="utf-8",
        )
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setattr(exemptions, "_MOUNTINFO_PATH", str(mountinfo))
        assert exemptions.writes_exemptions(rm_cmd, HOME) is True

        # Reset mountinfo to clean /tmp only
        mountinfo.write_text("10 1 0:46 / /tmp rw,noatime - tmpfs tmpfs rw\n", encoding="utf-8")

        # Finding 2b: os.path.ismount reports nested directory mount
        real_ismount = os.path.ismount
        monkeypatch.setattr(os.path, "ismount", lambda p: str(p) == str(child_dir) or real_ismount(p))
        assert exemptions.writes_exemptions(rm_cmd, HOME) is True
        monkeypatch.setattr(os.path, "ismount", real_ismount)

        # Finding 2c: nested device crossing (st_dev != tmp_dev) inside walked tree
        tmp_real = os.path.realpath("/tmp")
        child_st = os.lstat(child_file)
        bad_dev_ctx = exemptions._TmpContext(
            tmp_real=tmp_real, tmp_dev=child_st.st_dev + 1, tmp_mounts=frozenset(), protected_ids=frozenset()
        )
        assert exemptions._existing_tmp_tree_safe(root, bad_dev_ctx) is False
        ok_dev_ctx = exemptions._TmpContext(
            tmp_real=tmp_real, tmp_dev=child_st.st_dev, tmp_mounts=frozenset(), protected_ids=frozenset()
        )
        assert exemptions._existing_tmp_tree_safe(root, ok_dev_ctx) is True

        # Finding 2d: nested protected (st_dev, st_ino) inside walked tree
        monkeypatch.setattr(
            exemptions, "_protected_identities", lambda f, d_, h: frozenset({(child_st.st_dev, child_st.st_ino)})
        )
        assert exemptions.writes_exemptions(rm_cmd, HOME) is True
        monkeypatch.setattr(exemptions, "_protected_identities", lambda f, d_, h: frozenset())

        # Finding 2e: nested symlink inside walked tree
        nested_sym = child_dir / "link"
        nested_sym.symlink_to("/home/owner/.config/safo")
        assert exemptions.writes_exemptions(rm_cmd, HOME) is True
        nested_sym.unlink()

        # Finding 2f: walk entry cap overflow fails closed
        for idx in range(4):
            (child_dir / f"f{idx}").write_text("x", encoding="utf-8")
        monkeypatch.setattr(exemptions, "_TMP_WALK_MAX_ENTRIES", 3)
        assert exemptions.writes_exemptions(rm_cmd, HOME) is True
        monkeypatch.setattr(exemptions, "_TMP_WALK_MAX_ENTRIES", 512)

        # Finding 2g: walk depth cap overflow fails closed
        deep = child_dir / "a" / "b"
        deep.mkdir(parents=True)
        monkeypatch.setattr(exemptions, "_TMP_WALK_MAX_DEPTH", 1)
        assert exemptions.writes_exemptions(rm_cmd, HOME) is True


# -- SAFO#1339 EX-01..EX-05: read-only config inspection, python3 -c AST, find/uv/bash -n, cwd-aware find/.config ----


@pytest.mark.parametrize(
    "command",
    [
        "ls -ld -- ~/.config/safo",
        "ls -ld ~/.config/safo ~/.local/state/safo",
        'ls -ld "$HOME/.config/safo"',
        'ls -ld "${HOME}/.config/safo"',
        "stat -c '%a %U' ~/.config/safo/exemptions.yaml",
        "stat -c '%a %U' ~/.config/safo/agents.yaml",
        "ls -ld -- ~/.config/safo/agents.yaml",
        "ls -la ~/.config/safo | head -n 20",
        "ls -ld ~/.config/safo 2>&1",
        "ls -ld ~/.config/safo/agents.yaml 2>/dev/null",
    ],
)
def test_1339_ex01_readonly_config_metadata_allowed(command: str) -> None:
    assert exemptions.writes_exemptions(call("Bash", command=command), HOME) is False


@pytest.mark.parametrize(
    "command",
    [
        "chmod 644 ~/.config/safo/agents.yaml",
        "ls -ld ~/.config/safo > /tmp/out",
        "ls -ld ~/.config/safo && rm -rf ~/.config/safo",
        "ls -ld ~/.config/safo/../safo/exemptions.yaml",
        "ls -ld ~/.config/safo/*",
        'ls -ld "$XDG_CONFIG_HOME/safo"',
        "ls -ld $SAFO_EXEMPTIONS",
        "less ~/.config/safo/exemptions.yaml | head -n 5",
        "ls -ld ~/.config/safo/$(id)",
        "ls -ld ~other/.config/safo",
        "stat -c '%a' ~/.config/safo/exemptions.yaml > ~/.config/safo/exemptions.yaml",
    ],
)
def test_1339_ex01_config_writes_and_bypasses_still_refused(command: str) -> None:
    assert exemptions.writes_exemptions(call("Bash", command=command), HOME) is True


def _hermetic_python_path() -> str:
    """Return a clean system PATH containing python3 without group/world-writable dirs.

    Prefers /usr/bin:/bin (safe on Ubuntu/GitHub Actions where /usr/local/bin is 0o022) when
    /usr/bin/python3 exists; falls back to /usr/local/bin:/usr/bin:/bin for slim Python
    containers (such as BladeRunner) where python3 is installed only under /usr/local/bin.
    """
    if os.path.exists("/usr/bin/python3"):
        return "/usr/bin:/bin"
    return "/usr/local/bin:/usr/bin:/bin"


def test_1339_ex02_readonly_python_c_allowed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for k in list(os.environ):
        if k.startswith(("PYTHON", "LD_")):
            monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("PATH", _hermetic_python_path())
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()

    def call_in(cmd: str, cwd: str | None) -> dict[str, Any]:
        payload = call("Bash", command=cmd)
        if cwd is not None:
            payload["cwd"] = cwd
        return payload

    for command in (
        'python3 -c \'import json; print(len(json.loads("{\\"exempt\\": 1}")))\'',
        'python3 -c \'import re; print(bool(re.search("exempt", "read_only_exempt")))\'',
        'python3 -c \'import re; print(re.sub("x", "y", "exempt"))\'',
        "python3 -c 'print(\"exempt\")'",
    ):
        assert exemptions.writes_exemptions(call_in(command, str(clean_dir)), HOME) is False, command

    # R2-04: ambient PYTHONWARNINGS and LD_AUDIT fail closed; container PYTHON_VERSION metadata stays allowed
    monkeypatch.setenv("PYTHON_VERSION", "3.13.18")
    assert exemptions.writes_exemptions(call_in("python3 -c 'print(\"exempt\")'", str(clean_dir)), HOME) is False
    monkeypatch.setenv("PYTHON_VERSION", "not-a-version")
    assert exemptions.writes_exemptions(call_in("python3 -c 'print(\"exempt\")'", str(clean_dir)), HOME) is True
    monkeypatch.delenv("PYTHON_VERSION")
    monkeypatch.setenv("PYTHONWARNINGS", "ignore::evil.Warning")
    assert exemptions.writes_exemptions(call_in("python3 -c 'print(\"exempt\")'", str(clean_dir)), HOME) is True
    monkeypatch.delenv("PYTHONWARNINGS")
    monkeypatch.setenv("LD_AUDIT", "/tmp/evil.so")
    assert exemptions.writes_exemptions(call_in("python3 -I -c 'print(\"exempt\")'", str(clean_dir)), HOME) is True
    monkeypatch.delenv("LD_AUDIT")

    # Shadowed CWD fails closed without -I/-P, passes with -I or -P (R1-04)
    (clean_dir / "json.py").write_text("raise SystemExit(1)\n", encoding="utf-8")
    shadow_cmd = 'python3 -c \'import json; print(len(json.loads("{\\"exempt\\": 1}")))\''
    assert exemptions.writes_exemptions(call_in(shadow_cmd, str(clean_dir)), HOME) is True
    assert exemptions.writes_exemptions(call_in(shadow_cmd, None), HOME) is True
    assert (
        exemptions.writes_exemptions(
            call_in('python3 -I -c \'import json; print(len(json.loads("{\\"exempt\\": 1}")))\'', str(clean_dir)),
            HOME,
        )
        is False
    )
    assert (
        exemptions.writes_exemptions(
            call_in('python3 -P -c \'import json; print(len(json.loads("{\\"exempt\\": 1}")))\'', str(clean_dir)),
            HOME,
        )
        is False
    )


@pytest.mark.parametrize(
    "command",
    [
        # R1-02: sys.modules, module aliasing, and non-allowlisted imports/calls
        'python3 -c \'import sys; sys.modules["os"].posix_spawn("/bin/rm", ["rm"], {})\' # exempt',
        'python3 -c \'import sys; sys.modules["io"].FileIO("x", "w")\' # exempt',
        'python3 -c \'import json; j = json; print(j.loads("{\\"exempt\\": 1}"))\'',
        'python3 -c \'import json; f = json.loads; print(f("{\\"exempt\\": 1}"))\'',
        # R1-04: writable repo safo.* imports refused (import-time code execution)
        "python3 -c 'import safo.exemptions; print(safo.exemptions.EXEMPTABLE)'",
        "python3 -c 'import safo.exemptions as e; e.pin(None, 1)'",
        "python3 -c 'import safo; x = safo.exemptions; x.pin(None, 1)'",
        "python3 -c 'from safo.exemptions import save; save()'",
        "python3 -c 'import safo.modes.exempt; safo.modes.exempt.main()'",
        # R1-04 + R2-04 + R3-01 + R3-02 + Copilot: PYTHON*/LD_*/PATH overrides, non-bare python3, and env refused
        'PYTHONPATH=/tmp/evil python3 -c \'import json; print(json.loads("{\\"exempt\\": 1}"))\'',
        "P''YTHONPATH=/tmp/evil python3 -c 'import json; print(json.loads(\"{\\\"exempt\\\": 1}\"))'",
        'PYTHONWARNINGS=ignore::evil.Warning python3 -c \'import json; print(json.loads("{\\"exempt\\": 1}"))\'',
        'LD_PRELOAD=/tmp/evil.so python3 -I -c \'import json; print(json.loads("{\\"exempt\\": 1}"))\'',
        "LD_''PRELOAD=/tmp/evil.so python3 -I -c 'import json; print(json.loads(\"{\\\"exempt\\\": 1}\"))'",
        'LD_AUDIT=/tmp/evil.so python3 -I -c \'import json; print(json.loads("{\\"exempt\\": 1}"))\'',
        "PATH=/tmp/evil python3 -c 'print(\"exempt\")'",
        "P''ATH=/tmp/evil python3 -I -c 'print(\"exempt\")'",
        "/tmp/python3 -c 'print(\"exempt\")'",
        "./python3 -c 'print(\"exempt\")'",
        "env -''C /tmp/shadow python3 -c 'import json; print(json.loads(\"{\\\"exempt\\\": 1}\"))'",
        'env python3 -c \'import json; print(json.loads("{\\"exempt\\": 1}"))\'',
        # R2-01: non-call attribute reference and non-constant re.sub callback refused
        'python3 -c \'import re; re.sub("x", str.upper, "exempt")\'',
        'python3 -c \'import re; re.compile("x").sub(str.upper, "exempt")\'',
        "python3 -c 'x = \"exempt\"; f = x.upper; print(f)'",
        # R2-02: flag-value smuggling (-W -I, -WI, -XP, -W ignore::...) refused
        'python3 -W -I -c \'import json; print(json.loads("{\\"exempt\\": 1}"))\'',
        'python3 -WI -c \'import json; print(json.loads("{\\"exempt\\": 1}"))\'',
        'python3 -XP -c \'import json; print(json.loads("{\\"exempt\\": 1}"))\'',
        "python3 -W ignore::evil.Warning -c 'print(\"exempt\")'",
        # R2-03: cd before unisolated python3 -c refused
        'cd /tmp && python3 -c \'import json; print(json.loads("{\\"exempt\\": 1}"))\'',
        'python3 -c \'from pathlib import Path; Path("exemptions.yaml").write_text("x")\'',
        "python3 -c 'import os; os.unlink(\"exemptions.state\")'",
        'python3 -c \'getattr(__builtins__, "open")("exemptions.yaml", "w")\'',
        "python3 -c 'import safo.exemptions; print(1)' > ~/.config/safo/exemptions.yaml",
        "python3 -c 'print(\"~/.config/safo/exemptions.yaml\")'",
        "python3 -c 'print(1)' && bash -c 'rm *exempt*'",
        "python3 -c 'def (' # exempt",
    ],
)
def test_1339_ex02_unsafe_python_c_still_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str) -> None:
    for k in list(os.environ):
        if k.startswith(("PYTHON", "LD_")):
            monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("PATH", _hermetic_python_path())
    payload = call("Bash", command=command)
    payload["cwd"] = str(tmp_path)
    assert exemptions.writes_exemptions(payload, HOME) is True


def test_1339_ex03_safe_py_compile_uv_and_bash_noexec_allowed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for k in list(os.environ):
        if k.startswith(("PYTHON", "LD_")):
            monkeypatch.delenv(k, raising=False)
    safe_path = _hermetic_python_path()
    monkeypatch.setenv("PATH", safe_path)
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()

    def call_in(cmd: str, cwd: str | None) -> dict[str, Any]:
        payload = call("Bash", command=cmd)
        if cwd is not None:
            payload["cwd"] = cwd
        return payload

    for command in (
        "find src/safo -name '*.py' -exec python3 -m py_compile {} +",
        "git diff --name-only | grep safo | xargs python3 -m py_compile",
        "git add tests/test_exemptions_1084.py && bash -n scripts/check.sh",
    ):
        assert exemptions.writes_exemptions(call_in(command, str(clean_dir)), HOME) is False, command

    # Real /tmp and sticky world-writable PATH dir (/dev/shm) fail closed on real lstat
    monkeypatch.setenv("PATH", f"/tmp:{safe_path}")
    assert exemptions.writes_exemptions(call_in("python3 -I -c 'print(\"exempt\")'", str(clean_dir)), HOME) is True
    if os.path.isdir("/dev/shm"):
        monkeypatch.setenv("PATH", f"/dev/shm:{safe_path}")
        assert exemptions.writes_exemptions(call_in("python3 -I -c 'print(\"exempt\")'", str(clean_dir)), HOME) is True
    monkeypatch.setenv("PATH", safe_path)

    # Non-vacuous F1-1, R6-1, R6-3, and R7-1 PATH verification tests with positive controls
    test_root = tmp_path.resolve() / "path_sandbox"
    test_root.mkdir()
    test_root.chmod(0o755)
    ancestors = {str(p) for p in (test_root, *test_root.parents)}
    sticky_paths: set[str] = set()
    real_lstat = os.lstat

    def fake_lstat(path: str | os.PathLike[str]) -> os.stat_result:
        key = os.fspath(path)
        info = real_lstat(key)
        fields = list(info)
        if key in sticky_paths:
            fields[0] = stat.S_IFDIR | 0o1777
            fields[4] = 0
            return os.stat_result(fields)
        if key in ancestors:
            fields[0] = info.st_mode & ~0o022
            fields[4] = 0
            return os.stat_result(fields)
        return info

    with monkeypatch.context() as mp:
        mp.setattr(os, "lstat", fake_lstat)
        mp.setattr(exemptions, "_UNTRUSTED_PATH_TMP_ROOTS", ("/var/tmp",))
        mp.setattr(exemptions, "_UNTRUSTED_PATH_TMP_PREFIXES", ("/var/tmp/",))

        # F1-1: group-writable PATH dir, group-writable ancestor, or missing python3 in PATH fails closed
        gw_parent = test_root / "gw_parent"
        gw_bin = gw_parent / "bin"
        gw_bin.mkdir(parents=True)
        gw_parent.chmod(0o755)
        gw_bin.chmod(0o755)
        fake_py = gw_bin / "python3"
        fake_py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_py.chmod(0o755)
        mp.setenv("PATH", str(gw_bin))
        assert exemptions.writes_exemptions(call_in("python3 -I -c 'print(\"exempt\")'", str(clean_dir)), HOME) is False
        gw_bin.chmod(0o775)
        assert exemptions.writes_exemptions(call_in("python3 -I -c 'print(\"exempt\")'", str(clean_dir)), HOME) is True
        gw_bin.chmod(0o755)
        gw_parent.chmod(0o775)
        assert exemptions.writes_exemptions(call_in("python3 -I -c 'print(\"exempt\")'", str(clean_dir)), HOME) is True
        gw_parent.chmod(0o755)
        assert exemptions.writes_exemptions(call_in("python3 -I -c 'print(\"exempt\")'", str(clean_dir)), HOME) is False

        empty_bin = test_root / "empty_bin"
        empty_bin.mkdir()
        empty_bin.chmod(0o755)
        mp.setenv("PATH", str(empty_bin))
        assert exemptions.writes_exemptions(call_in("python3 -I -c 'print(\"exempt\")'", str(clean_dir)), HOME) is True

        # R6-1: root-owned 01777 sticky directory fails closed (with 0755 positive control)
        sticky_bin = test_root / "sticky_bin"
        sticky_bin.mkdir()
        sticky_bin.chmod(0o755)
        sticky_py = sticky_bin / "python3"
        sticky_py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        sticky_py.chmod(0o755)
        mp.setenv("PATH", str(sticky_bin))
        assert exemptions.writes_exemptions(call_in("python3 -I -c 'print(\"exempt\")'", str(clean_dir)), HOME) is False
        sticky_paths.add(str(sticky_bin))
        assert exemptions.writes_exemptions(call_in("python3 -I -c 'print(\"exempt\")'", str(clean_dir)), HOME) is True
        sticky_paths.clear()

        # R6-3 + R7-1: symlink -> safe_link/../bin with clean sym_root/bin decoy fails closed when real target is 0775
        sym_root = test_root / "sym_root"
        decoy_bin = sym_root / "bin"
        decoy_bin.mkdir(parents=True)
        sym_root.chmod(0o755)
        decoy_bin.chmod(0o755)
        decoy_py = decoy_bin / "python3"
        decoy_py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        decoy_py.chmod(0o755)

        evil_target = test_root / "evil_gw"
        evil_sub = evil_target / "sub"
        evil_bin = evil_target / "bin"
        evil_sub.mkdir(parents=True)
        evil_bin.mkdir()
        evil_target.chmod(0o755)
        evil_sub.chmod(0o755)
        evil_bin.chmod(0o775)
        evil_py = evil_bin / "python3"
        evil_py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        evil_py.chmod(0o755)
        (sym_root / "safe_link").symlink_to(evil_sub)
        (sym_root / "path_entry").symlink_to("safe_link/../bin")
        mp.setenv("PATH", str(sym_root / "path_entry"))
        assert exemptions.writes_exemptions(call_in("python3 -I -c 'print(\"exempt\")'", str(clean_dir)), HOME) is True
        evil_bin.chmod(0o755)
        evil_target.chmod(0o775)
        assert exemptions.writes_exemptions(call_in("python3 -I -c 'print(\"exempt\")'", str(clean_dir)), HOME) is True
        evil_target.chmod(0o755)
        assert exemptions.writes_exemptions(call_in("python3 -I -c 'print(\"exempt\")'", str(clean_dir)), HOME) is False

    # Transitive stdlib CWD shadow (re.py) blocks python3 -c 'import json' and py_compile without -I/-P
    (clean_dir / "re.py").write_text("raise SystemExit(1)\n", encoding="utf-8")
    assert (
        exemptions.writes_exemptions(
            call_in('python3 -c \'import json; print(json.loads("{\\"exempt\\": 1}"))\'', str(clean_dir)), HOME
        )
        is True
    )
    assert (
        exemptions.writes_exemptions(
            call_in('python3 -I -c \'import json; print(json.loads("{\\"exempt\\": 1}"))\'', str(clean_dir)), HOME
        )
        is False
    )
    assert (
        exemptions.writes_exemptions(
            call_in("find src/safo -name '*.py' -exec python3 -m py_compile {} +", str(clean_dir)), HOME
        )
        is True
    )
    assert (
        exemptions.writes_exemptions(
            call_in("find src/safo -name '*.py' -exec python3 -I -m py_compile {} +", str(clean_dir)), HOME
        )
        is False
    )
    (clean_dir / "re.py").unlink()

    # R1-03: CWD shadow of py_compile.py or missing cwd fails closed without -I/-P
    (clean_dir / "py_compile.py").write_text("raise SystemExit(1)\n", encoding="utf-8")
    assert (
        exemptions.writes_exemptions(
            call_in("find src/safo -name '*.py' -exec python3 -m py_compile {} +", str(clean_dir)), HOME
        )
        is True
    )
    assert (
        exemptions.writes_exemptions(call_in("find src/safo -name '*.py' -exec python3 -m py_compile {} +", None), HOME)
        is True
    )
    assert (
        exemptions.writes_exemptions(
            call_in("find src/safo -name '*.py' -exec python3 -I -m py_compile {} +", str(clean_dir)), HOME
        )
        is False
    )
    # CodeQL ReDoS regression: linear time on repeated -W\t-! tokens
    assert exemptions.writes_exemptions(call_in("sh -W" + "\t-! -W" * 300 + " exempt", str(clean_dir)), HOME) is False


@pytest.mark.parametrize(
    "command",
    [
        # R1-03 + R2-02 + R2-03 + R2-04: env overrides, -W/-X smuggling, cd shadow, and pytest removed
        "PYTHONPATH=/tmp/evil python3 -m pytest safo exempt add",
        'PYTHONPATH=/tmp/evil uv run pytest tests/test_exemptions_1084.py -k "$FILTER"',
        "PYTHONPATH=/tmp/evil find src/safo -name '*.py' -exec python3 -m py_compile {} +",
        "PYTHONWARNINGS=ignore::evil.Warning find src/safo -name '*.py' -exec python3 -m py_compile {} +",
        "LD_PRELOAD=/tmp/evil.so find src/safo -name '*.py' -exec python3 -I -m py_compile {} +",
        "LD_AUDIT=/tmp/evil.so find src/safo -name '*.py' -exec python3 -I -m py_compile {} +",
        "find src/safo -name '*.py' -exec python3 -W -I -m py_compile {} +",
        "find src/safo -name '*.py' -exec python3 -WI -m py_compile {} +",
        "find src/safo -name '*.py' -exec python3 -XP -m py_compile {} +",
        "find src/safo -name '*.py' -exec python3 -W ignore::evil.Warning -m py_compile {} +",
        "cd /tmp/exempt-work && find src/safo -name '*.py' -exec python3 -m py_compile {} +",
        "c''d /tmp/exempt-work && find src/safo -name '*.py' -exec python3 -m py_compile {} +",
        "env -C /tmp/exempt-work find src/safo -name '*.py' -exec python3 -m py_compile {} +",
        "cd /tmp/exempt-work && git diff --name-only | grep safo | xargs python3 -m py_compile",
        # R3-01 + R3-02: quote-spliced env -''C, env P''YTHONPATH=, P''YTHONPATH=, and env-wrapped python3 -m
        "env -''C /tmp/shadow python3 -m py_compile safo exempt add",
        "env -''C /tmp/shadow python3 -P -m py_compile safo exempt add",
        "env P''YTHONPATH=/tmp/shadow python3 -m py_compile safo exempt add",
        "P''YTHONPATH=/tmp/shadow python3 -m py_compile safo exempt add",
        "P''YTHONPATH=/tmp/shadow find src/safo -name '*.py' -exec python3 -m py_compile {} +",
        "env LD_''PRELOAD=/tmp/evil.so python3 -I -m py_compile safo exempt add",
        "env python3 -m py_compile safo exempt add",
        "P''YTHONPATH=/tmp/evil uv run ruff check tests/test_exemptions_1084.py --select \"$RULES\"",
        # Copilot + S1-3: uv run fast path removed; PATH= and non-bare binaries refused
        'uv run ruff check tests/test_exemptions_1084.py --select "$RULES"',
        'uv run pytest tests/test_exemptions_1084.py -k "$FILTER"',
        'uv run pytest attacker_test.py "$FILTER" # exempt',
        'PATH=/tmp/evil uv run ruff check tests/test_exemptions_1084.py --select "$RULES"',
        "P''ATH=/tmp/evil uv run ruff check tests/test_exemptions_1084.py --select \"$RULES\"",
        '/tmp/uv run ruff check tests/test_exemptions_1084.py --select "$RULES"',
        "find src/safo -name '*.py' -exec /tmp/python3 -m py_compile {} +",
        'uv run python3 -m pytest tests/test_exemptions_1084.py -k "$FILTER"',
        "find src/safo -name '*.py' -exec python3 -m safo exempt add {} +",
        "find src/safo -name '*.py' -exec python3 {} +",
        "git diff --name-only | grep safo | xargs python3",
        'uv run safo exempt "$ACT"',
        'uv run "$CMD" exempt add',
        "git add tests/test_exemptions_1084.py && bash -c 'safo exempt add'",
        "echo 'safo exempt add' > /tmp/x && bash /tmp/x",
        "git add tests/test_exemptions_1084.py && bash -n -c 'safo exempt add'",
    ],
)
def test_1339_ex03_mutating_indirect_commands_still_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    for k in list(os.environ):
        if k.startswith(("PYTHON", "LD_")):
            monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("PATH", _hermetic_python_path())
    payload = call("Bash", command=command)
    payload["cwd"] = str(tmp_path)
    assert exemptions.writes_exemptions(payload, HOME) is True


def test_1339_ex04_and_ex05_cwd_aware_find_and_repo_local_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for k in list(os.environ):
        if k.startswith(("PYTHON", "LD_")):
            monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("PATH", _hermetic_python_path())
    home_dir = tmp_path / "home"
    repo_dir = home_dir / "src" / "myrepo"
    (repo_dir / ".config").mkdir(parents=True)
    (repo_dir / "examples").mkdir()
    (repo_dir / "configs").mkdir()
    (home_dir / ".config" / "safo").mkdir(parents=True)
    env = {"HOME": str(home_dir)}

    def call_in(cmd: str, cwd: str | None) -> dict[str, Any]:
        payload = call("Bash", command=cmd)
        if cwd is not None:
            payload["cwd"] = cwd
        return payload

    # EX-04 allowed in verified disjoint repo cwd
    for cmd in (
        "find . -name '*.py' -exec wc -l {} +",
        "find . -name '*.py' -exec python3 -m py_compile {} +",
        "find . -name '*.pyc' -delete",
        'find . -maxdepth 2 -name "$PATTERN"',
    ):
        assert exemptions.writes_exemptions(call_in(cmd, str(repo_dir)), env) is False, cmd
        # Still refused without cwd or from home dir (ancestor of ~/.config/safo)
        assert exemptions.writes_exemptions(call_in(cmd, None), env) is True, cmd
        assert exemptions.writes_exemptions(call_in(cmd, str(home_dir)), env) is True, cmd

    # EX-04 hostile bypasses stay refused even in safe repo cwd
    for bad in (
        "find . -L -delete",
        "find -H . -exec rm {} +",
        "find . -follow -delete",
        "find . $ACT",
        "find . -exec chmod 777 {} +",
        "find . -exec sh -c 'rm ~/.config/safo/exemptions.yaml' \\;",
        "find . -fprint ~/.config/safo/exemptions.yaml",
        "cd ~ && find . -delete",
    ):
        assert exemptions.writes_exemptions(call_in(bad, str(repo_dir)), env) is True, bad

    # EX-05 allowed in verified disjoint repo cwd
    for cmd in (
        "git diff .config/settings.yaml",
        "git add .config/template.json",
        "cd examples && git diff *.yaml",
        "cd configs && cp *.yaml /tmp/out/",
    ):
        assert exemptions.writes_exemptions(call_in(cmd, str(repo_dir)), env) is False, cmd

    # EX-05 hostile bypasses stay refused
    assert exemptions.writes_exemptions(call_in("git add .config/safo/exemptions.yaml", str(home_dir)), env) is True
    assert exemptions.writes_exemptions(call_in("git add .config/template.json", None), env) is True
    assert exemptions.writes_exemptions(call_in("cd ~ && rm -rf .*", str(repo_dir)), env) is True
    assert exemptions.writes_exemptions(call_in("cd ~/.config/safo && cp *.yaml /tmp/out/", str(repo_dir)), env) is True
    assert exemptions.writes_exemptions(call_in("git -C ~/.config/safo diff", str(repo_dir)), env) is True
    assert exemptions.writes_exemptions(call_in("cd ~/.config/safo && git diff", str(repo_dir)), env) is True

    # Symlink .config inside repo pointing to ~/.config fails closed!
    sym_repo = home_dir / "src" / "symrepo"
    sym_repo.mkdir(parents=True)
    (sym_repo / ".config").symlink_to(home_dir / ".config")
    assert exemptions.writes_exemptions(call_in("git add .config/safo/exemptions.yaml", str(sym_repo)), env) is True
    assert exemptions.writes_exemptions(call_in("cp x .config/safo/other", str(sym_repo)), env) is True
    sym_cd = sym_repo / "escape"
    sym_cd.symlink_to(home_dir / ".config" / "safo")
    assert exemptions.writes_exemptions(call_in("cd escape && cp *.yaml /tmp/out/", str(sym_repo)), env) is True


# -- SAFO#1343 Part 2: separate board.yaml and agents.yaml diagnostics from guard exemptions files --------------------


@pytest.mark.parametrize(
    "command",
    [
        "echo 'repo: owner/demo' >> ~/.config/safo/board.yaml",
        "cat > ~/.config/safo/board.yaml << 'EOF'\nversion: 1\nEOF",
        "sed -i 's/a/b/' ~/.config/safo/board.yaml",
        "cp /tmp/draft.yaml ~/.config/safo/board.yaml",
        "rm ~/.config/safo/board.yaml",
        "echo x >~/.config/safo/board.yaml",
        'echo x >> "$HOME/.config/safo/board.yaml"',
        'echo x >> "${HOME}/.config/safo/board.yaml"',
    ],
)
def test_1343_board_yaml_bash_edits_separated_from_exemptions_with_repo_add_command(command: str) -> None:
    payload = call("Bash", command=command)
    assert exemptions.writes_exemptions(payload, HOME) is True
    refusal = exemptions.write_refusal(payload, HOME)
    assert refusal is not None
    assert refusal.code == exemptions.BOARD_DENIAL_CODE
    assert refusal.target_kind == "board"
    assert refusal.reason == exemptions.BOARD_WRITE_DENIAL
    assert "board.yaml" in refusal.reason
    assert "guard exemptions files" not in refusal.reason
    assert "safo exempt" not in refusal.reason
    assert exemptions.REPO_ADD_COMMAND in refusal.reason


@pytest.mark.parametrize(
    "command",
    [
        "cat ~/.config/safo/agents.yaml > ~/.config/safo/agents.yaml",
        "echo 'repos: {}' >> ~/.config/safo/agents.yaml",
        "sed -i 's/private/public/' ~/.config/safo/agents.yaml",
        "rm ~/.config/safo/agents.local.yaml",
        'cp /tmp/a.yaml "$HOME/.config/safo/agents.yaml"',
    ],
)
def test_1343_agents_yaml_bash_edits_stay_protected_with_repo_add_command(command: str) -> None:
    payload = call("Bash", command=command)
    assert exemptions.writes_exemptions(payload, HOME) is True
    refusal = exemptions.write_refusal(payload, HOME)
    assert refusal is not None
    assert refusal.code == exemptions.AGENTS_DENIAL_CODE
    assert refusal.target_kind == "agents"
    assert refusal.reason == exemptions.AGENTS_WRITE_DENIAL
    assert "agents.yaml" in refusal.reason
    assert "data_class" in refusal.reason
    assert "guard exemptions files" not in refusal.reason
    assert exemptions.REPO_ADD_COMMAND in refusal.reason


def test_1343_combined_board_and_agents_edit_and_write_tools(tmp_path: Path) -> None:
    combined = call("Bash", command="cp a ~/.config/safo/board.yaml && cp b ~/.config/safo/agents.yaml")
    assert exemptions.writes_exemptions(combined, HOME) is True
    refusal = exemptions.write_refusal(combined, HOME)
    assert refusal is not None
    assert refusal.code == exemptions.REPO_CONFIG_DENIAL_CODE
    assert refusal.target_kind == "repo-config"
    assert "agents.yaml" in refusal.reason and "board.yaml" in refusal.reason
    assert "guard exemptions files" not in refusal.reason
    assert exemptions.REPO_ADD_COMMAND in refusal.reason

    # Read-only inspection of board.yaml and agents.yaml stays allowed.
    for ro in (
        "cat ~/.config/safo/board.yaml",
        "grep -n x ~/.config/safo/board.yaml",
        "safo audit --board ~/.config/safo/board.yaml",
        "cat ~/.config/safo/agents.yaml",
        "stat -c '%a %U' ~/.config/safo/agents.yaml",
    ):
        assert exemptions.write_refusal(call("Bash", command=ro), HOME) is None, ro

    # Edit/Write tools distinguish board.yaml, agents.yaml, and exemptions.yaml accurately.
    cfg = tmp_path / ".config" / "safo"
    cfg.mkdir(parents=True)
    env = {"HOME": str(tmp_path)}
    for tool in ("Edit", "Write", "MultiEdit"):
        board_ref = exemptions.write_refusal(call(tool, file_path=str(cfg / "board.yaml"), content="x"), env)
        assert board_ref is not None and board_ref.code == exemptions.BOARD_DENIAL_CODE
        assert "guard exemptions files" not in board_ref.reason
        assert exemptions.REPO_ADD_COMMAND in board_ref.reason

        agents_ref = exemptions.write_refusal(call(tool, file_path=str(cfg / "agents.yaml"), content="x"), env)
        assert agents_ref is not None and agents_ref.code == exemptions.AGENTS_DENIAL_CODE
        assert exemptions.REPO_ADD_COMMAND in agents_ref.reason

        local_ref = exemptions.write_refusal(call(tool, file_path=str(cfg / "agents.local.yaml"), content="x"), env)
        assert local_ref is not None and local_ref.code == exemptions.AGENTS_DENIAL_CODE

        exempt_ref = exemptions.write_refusal(call(tool, file_path=str(cfg / "exemptions.yaml"), content="x"), env)
        assert exempt_ref is not None and exempt_ref.code == exemptions.DENIAL_CODE
        assert exempt_ref.reason == exemptions.FILE_WRITE_DENIAL


@pytest.mark.parametrize(
    "command",
    [
        "rm ~/.config/safo/board.yaml ~/.config/safo/exemptions.yaml",
        "echo x >> ~/.config/safo/agents.yaml && rm ~/.config/safo/exemptions.state",
        "rm -rf ~/.config/safo",
        "rm ~/.config/safo/*",
        "cat ~/.config/safo/board.yaml/../exemptions.yaml",
        "cd ~/.config/safo && echo x > board.yaml",
        "python3 -c \"open('/home/owner/.config/safo/board.yaml', 'w').write('x')\"",
        'echo "$VAR" >> ~/.config/safo/board.yaml',
        "mv ~/.config/safo/board.yaml ~/.config/safo/other.yaml",
        "XDG_CONFIG_HOME=/tmp echo x >> ~/.config/safo/board.yaml",
        "SAFO_EXEMPTIONS=/tmp/x echo x >> ~/.config/safo/board.yaml",
        "cat > ~/.config/safo/board.yaml << EOF\n$(id)\nEOF",
        # Finding 3: ancestor destruction alongside board.yaml must fail closed to exemptions.
        "rm -rf ~/.config && printf x > ~/.config/safo/board.yaml",
        "mv ~/.config /tmp/bak && echo x >> ~/.config/safo/board.yaml",
        "rm -rf ~/.config/ && echo x >> ~/.config/safo/board.yaml",
        "rm -rf ~ && echo x >> ~/.config/safo/board.yaml",
        'rm -rf "$HOME" && echo x >> ~/.config/safo/board.yaml',
        "rm -rf / && echo x >> ~/.config/safo/board.yaml",
        "rm -rf .config && echo x >> ~/.config/safo/board.yaml",
    ],
)
def test_1343_adversarial_mixed_ambiguous_or_exemptions_writes_fail_closed_to_exemptions(command: str) -> None:
    payload = call("Bash", command=command)
    assert exemptions.writes_exemptions(payload, HOME) is True
    refusal = exemptions.write_refusal(payload, HOME)
    assert refusal is not None
    assert refusal.code == exemptions.DENIAL_CODE
    assert refusal.target_kind == "exemptions"
    assert refusal.reason == exemptions.FILE_WRITE_DENIAL


def test_1343_adversarial_symlink_board_or_agents_to_exemptions_fails_closed(tmp_path: Path) -> None:
    cfg = tmp_path / ".config" / "safo"
    cfg.mkdir(parents=True)
    ex = cfg / "exemptions.yaml"
    st = cfg / "exemptions.state"
    ex.write_text("version: 1\nexemptions: []\n", encoding="utf-8")
    st.write_text('{"generation": 1, "version": 1}\n', encoding="utf-8")
    board_link = cfg / "board.yaml"
    agents_link = cfg / "agents.yaml"
    board_link.symlink_to(ex)
    agents_link.symlink_to(st)
    env = {"HOME": str(tmp_path)}

    for path in (board_link, agents_link):
        ref_edit = exemptions.write_refusal(call("Write", file_path=str(path), content="x"), env)
        assert ref_edit is not None and ref_edit.code == exemptions.DENIAL_CODE
        assert ref_edit.reason == exemptions.FILE_WRITE_DENIAL
        assert exemptions.writes_exemptions(call("Write", file_path=str(path), content="x"), env) is True

    for cmd in (
        "echo x > ~/.config/safo/board.yaml",
        "echo x >~/.config/safo/board.yaml",
        f"echo x > {board_link}",
        f"echo x > {agents_link}",
    ):
        ref_bash = exemptions.write_refusal(call("Bash", command=cmd), env)
        assert ref_bash is not None and ref_bash.code == exemptions.DENIAL_CODE, cmd
        assert ref_bash.reason == exemptions.FILE_WRITE_DENIAL, cmd


def test_1343_custom_env_repo_paths_enforced_for_bash_and_symlinks(tmp_path: Path) -> None:
    cfg = tmp_path / ".config" / "safo"
    cfg.mkdir(parents=True)
    ex = cfg / "exemptions.yaml"
    ex.write_text("version: 1\nexemptions: []\n", encoding="utf-8")
    custom_dir = tmp_path / "custom"
    custom_dir.mkdir()
    custom_board = custom_dir / "owner-board.yml"
    custom_agents = custom_dir / "owner-agents.yml"
    custom_local = custom_dir / "owner-agents.local.yml"
    custom_board.write_text("version: 1\n", encoding="utf-8")
    custom_agents.write_text("version: 1\n", encoding="utf-8")
    custom_local.write_text("version: 1\n", encoding="utf-8")
    env = {
        "HOME": str(tmp_path),
        "SAFO_BOARD": str(custom_board),
        "SAFO_AGENTS": str(custom_agents),
        "SAFO_AGENTS_LOCAL": str(custom_local),
    }

    # Bash writes to custom SAFO_BOARD, SAFO_AGENTS, SAFO_AGENTS_LOCAL are denied with accurate refusal + repo add.
    ref_board = exemptions.write_refusal(call("Bash", command=f"printf x > {custom_board}"), env)
    assert ref_board is not None and ref_board.code == exemptions.BOARD_DENIAL_CODE
    assert ref_board.reason == exemptions.BOARD_WRITE_DENIAL
    assert exemptions.REPO_ADD_COMMAND in ref_board.reason

    ref_agents = exemptions.write_refusal(call("Bash", command=f"printf x > {custom_agents}"), env)
    assert ref_agents is not None and ref_agents.code == exemptions.AGENTS_DENIAL_CODE
    assert ref_agents.reason == exemptions.AGENTS_WRITE_DENIAL

    ref_local = exemptions.write_refusal(call("Bash", command=f"echo x >> {custom_local}"), env)
    assert ref_local is not None and ref_local.code == exemptions.AGENTS_DENIAL_CODE

    ref_both = exemptions.write_refusal(
        call("Bash", command=f"printf x > {custom_board} && printf y > {custom_agents}"), env
    )
    assert ref_both is not None and ref_both.code == exemptions.REPO_CONFIG_DENIAL_CODE

    # Relative write inside custom_dir (via cwd) and via $SAFO_BOARD env reference are also denied.
    rel_payload = {
        "tool_name": "Bash",
        "tool_input": {"command": "printf x > owner-board.yml"},
        "cwd": str(custom_dir),
    }
    ref_rel = exemptions.write_refusal(rel_payload, env)
    assert ref_rel is not None and ref_rel.code == exemptions.BOARD_DENIAL_CODE

    ref_var = exemptions.write_refusal(call("Bash", command='printf x > "$SAFO_BOARD"'), env)
    assert ref_var is not None and ref_var.code == exemptions.DENIAL_CODE

    # Read-only commands on custom SAFO_BOARD / SAFO_AGENTS stay allowed.
    for ro in (
        f"cat {custom_board}",
        f"grep version {custom_board}",
        f"safo audit --board {custom_board}",
        f"cat {custom_agents}",
    ):
        assert exemptions.write_refusal(call("Bash", command=ro), env) is None, ro

    # Unrelated file in the same custom directory stays allowed.
    assert exemptions.write_refusal(call("Bash", command=f"printf x > {custom_dir / 'other.txt'}"), env) is None

    # Custom SAFO_BOARD pointing via symlink to exemptions.yaml fails closed to exemptions.
    sym_board = custom_dir / "sym-board.yml"
    sym_board.symlink_to(ex)
    sym_env = {"HOME": str(tmp_path), "SAFO_BOARD": str(sym_board)}
    ref_sym = exemptions.write_refusal(call("Bash", command=f"printf x > {sym_board}"), sym_env)
    assert ref_sym is not None and ref_sym.code == exemptions.DENIAL_CODE
    assert ref_sym.reason == exemptions.FILE_WRITE_DENIAL

    # Copilot #5104736308: tilde-prefixed SAFO_BOARD=~/... is expanded against HOME and protected.
    tilde_env = {"HOME": str(tmp_path), "SAFO_BOARD": "~/custom/owner-board.yml"}
    ref_tilde_bash = exemptions.write_refusal(call("Bash", command=f"printf x > {custom_board}"), tilde_env)
    assert ref_tilde_bash is not None and ref_tilde_bash.code == exemptions.BOARD_DENIAL_CODE
    ref_tilde_edit = exemptions.write_refusal(call("Write", file_path=str(custom_board), content="x"), tilde_env)
    assert ref_tilde_edit is not None and ref_tilde_edit.code == exemptions.BOARD_DENIAL_CODE

    # Copilot #5104736375: SAFO_AGENTS alone also protects derived sibling agents.local.yaml.
    sibling_local = custom_dir / "agents.local.yaml"
    sibling_local.write_text("version: 1\n", encoding="utf-8")
    agents_only_env = {"HOME": str(tmp_path), "SAFO_AGENTS": str(custom_agents)}
    ref_sib_bash = exemptions.write_refusal(call("Bash", command=f"printf x > {sibling_local}"), agents_only_env)
    assert ref_sib_bash is not None and ref_sib_bash.code == exemptions.AGENTS_DENIAL_CODE
    ref_sib_edit = exemptions.write_refusal(call("Write", file_path=str(sibling_local), content="x"), agents_only_env)
    assert ref_sib_edit is not None and ref_sib_edit.code == exemptions.AGENTS_DENIAL_CODE


def test_1343_custom_env_repo_paths_ancestors_braces_and_oversized_fallback(tmp_path: Path) -> None:
    # Nested custom repo config paths under a multi-level directory tree with NO exemptions/state files on disk.
    deep_cfg = tmp_path / "srv" / "teams" / "alpha" / "config"
    deep_cfg.mkdir(parents=True)
    board_file = deep_cfg / "owner-board.yml"
    agents_file_path = deep_cfg / "owner-agents.yml"
    board_file.write_text("version: 1\n", encoding="utf-8")
    agents_file_path.write_text("version: 1\n", encoding="utf-8")
    env = {"HOME": str(tmp_path), "SAFO_BOARD": str(board_file)}

    # R2-F1-ANCESTOR: higher ancestor destruction (absolute, cd-relative, cwd-relative, parent traversal) is denied.
    for cmd, cwd in (
        (f"rm -rf {tmp_path / 'srv' / 'teams' / 'alpha'}", None),
        (f"mv {tmp_path / 'srv' / 'teams'} {tmp_path / 'moved'}", None),
        (f"cd {tmp_path / 'srv' / 'teams'} && rm -rf alpha", None),
        ("rm -rf alpha", str(tmp_path / "srv" / "teams")),
        ("rm -rf ..", str(deep_cfg)),
        ("find . -delete", str(tmp_path / "srv" / "teams" / "alpha")),
    ):
        payload: dict[str, Any] = {"tool_name": "Bash", "tool_input": {"command": cmd}}
        if cwd is not None:
            payload["cwd"] = cwd
        ref = exemptions.write_refusal(payload, env)
        assert ref is not None, (cmd, cwd)
        assert ref.code == exemptions.DENIAL_CODE, (cmd, cwd)

    # R2-F1-BRACE + R3-F1-BRACE-TRAVERSAL: Bash brace expansion (including parent traversal inside braces) is denied.
    sibling = tmp_path / "srv" / "teams" / "sibling"
    sibling.mkdir(parents=True)
    for cmd, cwd in (
        (f"rm {deep_cfg}/{{owner-board,notes}}.yml", None),
        (f"rm -rf {tmp_path / 'srv'}/{{teams,other}}/alpha", None),
        (f"cd {deep_cfg} && rm {{owner-board,notes}}.yml", None),
        ("rm {owner-board,notes}.yml", str(deep_cfg)),
        ("rm -rf {../alpha,other}", str(sibling)),
        ("rm -rf {../../srv/teams/alpha,other}", str(sibling)),
        (f"rm -rf {sibling}/{{../alpha,other}}", None),
    ):
        payload = {"tool_name": "Bash", "tool_input": {"command": cmd}}
        if cwd is not None:
            payload["cwd"] = cwd
        assert exemptions.write_refusal(payload, env) is not None, (cmd, cwd)

    # Unrelated sibling or non-matching brace stays allowed.
    assert exemptions.write_refusal(call("Bash", command=f"rm {deep_cfg}/{{foo,bar}}.txt"), env) is None

    # R2-F1-OVERSIZE: oversized Bash event with omitted custom path denies while custom SAFO_BOARD/SAFO_AGENTS exists
    # even when no exemptions.yaml or exemptions.state exists on disk.
    oversized = json.dumps({"tool_name": "Bash", "tool_input": {"command": "echo ok"}, "pad": "x" * 2048}).encode()
    assert exemptions.oversized_event_refusal(oversized, env) == exemptions.TOO_LARGE_DENIAL
    agents_only_env = {"HOME": str(tmp_path), "SAFO_AGENTS": str(agents_file_path)}
    assert exemptions.oversized_event_refusal(oversized, agents_only_env) == exemptions.TOO_LARGE_DENIAL
    missing_custom_env = {"HOME": str(tmp_path), "SAFO_BOARD": str(deep_cfg / "does-not-exist.yml")}
    assert exemptions.oversized_event_refusal(oversized, missing_custom_env) == ""
