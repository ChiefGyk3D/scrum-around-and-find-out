# SPDX-License-Identifier: Apache-2.0
"""#1084: owner-signed exemptions for the dispatch guard.

The signature check is stood in for by a function that accepts an armor only when it is the SHA-256 of the exact payload
it covers, so a test shows both that a valid entry is honored and that changing any signed field voids it. The real
verifier (ssh-keygen against the enrolled roster) is what runs in production; see docs/exemptions.md.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import hashlib
import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from hooksdata import agents_file, dispatch, hooks, read_log, set_mode, set_probe
from meterdata import NOW
from safo import exemptions, geminisign, guardlog
from safo import hooks as dispatch_hooks
from safo.exemptions import Entry
from safo.gemini import RefusedError
from safo.modes.exempt import _dump

TODAY = dt.date(2026, 12, 13)
BRIEF = "issue: acme/widgets#12\nlocal-llm: n/a - code\nfetch the page with the web-fetch helper"


def armor_for(payload: str) -> str:
    return "SIG-" + hashlib.sha256(payload.encode("ascii")).hexdigest()


def stand_in_verify(trust: object, payload: bytes, armor: str, **kwargs: Any) -> geminisign.Verified:
    assert kwargs["namespace"] == geminisign.MODEL_APPROVAL_NAMESPACE
    if armor != armor_for(payload.decode("ascii")):
        raise RefusedError("the approval's signature does not verify")
    return geminisign.Verified("owner-key", "fp", "sk-ssh-ed25519@openssh.com", True, True, True)


def make(signed: bool = True, **over: Any) -> Entry:
    base = Entry(
        rule="no-issue",
        match="substring",
        value="web-fetch helper",
        reason="the fetch helper reads public pages only",
        expires=TODAY + dt.timedelta(days=7),
        created=TODAY,
        created_by="owner",
        signature="",
        position=1,
    )
    entry = dataclasses.replace(base, **over)
    return (
        dataclasses.replace(entry, signature=armor_for(entry.payload()))
        if signed and "signature" not in over
        else entry
    )


def write(path: Path, entries: list[Entry]) -> Path:
    path.write_text(_dump(entries))
    path.chmod(0o600)
    return path


def verdict(*rules: str) -> dispatch_hooks.Verdict:
    return dispatch_hooks.Verdict(rules, tuple(f"why {r}" for r in rules), "sonnet", False, False)


@pytest.fixture(autouse=True)
def _verifier(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(geminisign, "verify", stand_in_verify)


def run_apply(path: Path, v: dispatch_hooks.Verdict, prompt: str = BRIEF) -> exemptions.Outcome:
    return exemptions.apply(v, prompt, {}, TODAY, path=path)


# -- honored only for its rule and scope ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("match", "value"),
    [
        ("substring", "web-fetch helper"),
        ("issue", "acme/widgets#12"),
        ("digest", hashlib.sha256(BRIEF.encode()).hexdigest()),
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


def test_the_never_exempt_set_covers_the_always_block_rules() -> None:
    assert set(dispatch_hooks.ALWAYS_BLOCK) <= set(exemptions.NEVER_EXEMPT)
    assert {dispatch_hooks.GEMINI_PAID, dispatch_hooks.APPROVAL, dispatch_hooks.UNKNOWN_MODEL} <= set(
        exemptions.NEVER_EXEMPT
    )
    assert exemptions.EXEMPTABLE and not set(exemptions.EXEMPTABLE) & set(exemptions.NEVER_EXEMPT)


@pytest.mark.parametrize("rule", exemptions.NEVER_EXEMPT)
def test_a_never_exempt_rule_is_ignored_even_with_a_valid_signature(tmp_path: Path, rule: str) -> None:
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


# -- ignored, with a diagnostic --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("over", "words"),
    [
        ({"expires": TODAY - dt.timedelta(days=1), "created": TODAY - dt.timedelta(days=5)}, "expired"),
        ({"expires": TODAY + dt.timedelta(days=31)}, "30 days ahead"),
        ({"rule": "no-such-rule"}, "unknown rule"),
        ({"signature": ""}, "unsigned"),
        ({"created": TODAY + dt.timedelta(days=1), "expires": TODAY + dt.timedelta(days=2)}, "future"),
    ],
)
def test_a_bad_entry_is_ignored_and_the_verdict_stands(tmp_path: Path, over: dict[str, Any], words: str) -> None:
    path = write(tmp_path / "e.yaml", [make(**over)])
    out = run_apply(path, verdict("no-issue"))
    assert out.verdict.rules == ("no-issue",) and out.exempted == ()
    assert any(code == "exemption-ignored" for _, code in out.notices)
    assert words in " ".join(exemptions.load(path, TODAY).problems)


def test_a_bad_signature_is_ignored_and_logged(tmp_path: Path) -> None:
    path = write(tmp_path / "e.yaml", [make(signature="SIG-not-the-owners")])
    out = run_apply(path, verdict("no-issue"))
    assert out.verdict.rules == ("no-issue",) and out.exempted == ()
    assert "no valid owner signature" in out.notices[0][0] and out.notices[0][1] == "exemption-ignored"


@pytest.mark.parametrize(
    "tamper",
    [
        {"value": "something broader"},
        {"reason": "another reason"},
        {"created_by": "someone"},
        {"rule": "no-local-step"},
    ],
)
def test_changing_any_signed_field_voids_the_signature(tmp_path: Path, tamper: dict[str, str]) -> None:
    signed = make()
    path = write(tmp_path / "e.yaml", [dataclasses.replace(signed, **tamper)])
    rule = tamper.get("rule", "no-issue")
    prompt = BRIEF + "\nsomething broader"
    out = run_apply(path, verdict(rule), prompt)
    assert out.exempted == ()


def test_extending_the_expiry_voids_the_signature(tmp_path: Path) -> None:
    signed = make()
    path = write(tmp_path / "e.yaml", [dataclasses.replace(signed, expires=TODAY + dt.timedelta(days=20))])
    assert run_apply(path, verdict("no-issue")).exempted == ()


def test_a_refused_signature_check_never_raises(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*args: object, **kwargs: object) -> None:
        raise OSError("no ssh-keygen")

    monkeypatch.setattr(geminisign, "verify", boom)
    path = write(tmp_path / "e.yaml", [make()])
    assert run_apply(path, verdict("no-issue")).exempted == ()


def test_an_entry_signed_in_the_wrong_namespace_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []

    def spy(trust: object, payload: bytes, armor: str, **kwargs: Any) -> geminisign.Verified:
        seen.append(kwargs["namespace"])
        return stand_in_verify(trust, payload, armor, **kwargs)

    monkeypatch.setattr(geminisign, "verify", spy)
    run_apply(write(tmp_path / "e.yaml", [make()]), verdict("no-issue"))
    assert seen == [geminisign.MODEL_APPROVAL_NAMESPACE]
    assert json.loads(make().payload())["purpose"] == exemptions.PURPOSE  # a model approval cannot be this payload


# -- the file as a whole fails closed --------------------------------------------------------------------------------


def good_text(tmp_path: Path) -> str:
    return write(tmp_path / "good.yaml", [make()]).read_text()


def file_cases(tmp_path: Path) -> list[tuple[str, Callable[[Path], None]]]:
    def text(body: str) -> Callable[[Path], None]:
        def make_file(p: Path) -> None:
            p.write_text(body)
            p.chmod(0o600)

        return make_file

    good = good_text(tmp_path)
    return [
        ("duplicate-key", text(good.replace("rule: no-issue", "rule: no-issue\n  rule: no-local-step", 1))),
        ("unknown-key", text(good.replace("reason:", "extra: 1\n  reason:", 1))),
        ("missing-expiry", text("\n".join(x for x in good.splitlines() if "expires" not in x) + "\n")),
        ("not-yaml", text("exemptions: [unclosed")),
        ("top-level-list", text("- a\n- b\n")),
        ("anchor", text(good.replace("version: 1", "version: &v 1"))),
        ("long-substring", text(good.replace("web-fetch helper", "x" * 201))),
        (
            "bad-date",
            text(
                good.replace("expires: '", "expires: 'soon", 1).replace(
                    "expires: " + (TODAY + dt.timedelta(days=7)).isoformat(), "expires: tomorrow"
                )
            ),
        ),
        ("duplicate-entry", text(good.replace("exemptions:\n", "exemptions:\n", 1) + _only_entry(good))),
        ("oversized", text("# " + "x" * exemptions.MAX_FILE_BYTES + "\n" + good)),
        ("too-many", lambda p: write(p, [make(value=f"v{i}") for i in range(exemptions.MAX_ENTRIES + 1)])),
        ("world-writable", lambda p: (text(good)(p), p.chmod(0o666))),
        ("a-directory", lambda p: p.mkdir()),
        ("a-fifo", lambda p: os.mkfifo(p)),
        ("a-symlink", lambda p: p.symlink_to(tmp_path / "good.yaml")),
    ]


def _only_entry(good: str) -> str:
    lines = good.splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith("- "))
    return "\n".join(lines[start:]) + "\n"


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
]


@pytest.mark.parametrize("name", CASE_NAMES)
def test_a_bad_file_exempts_nothing_and_says_so(tmp_path: Path, name: str) -> None:
    cases = dict(file_cases(tmp_path))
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


def test_the_path_follows_the_config_conventions(tmp_path: Path) -> None:
    assert exemptions.default_path({"HOME": str(tmp_path)}) == tmp_path / ".config" / "safo" / "exemptions.yaml"
    assert exemptions.default_path({"XDG_CONFIG_HOME": str(tmp_path)}) == tmp_path / "safo" / "exemptions.yaml"
    assert exemptions.default_path({"HOME": "/h", "SAFO_EXEMPTIONS": "/x/e.yaml"}) == Path("/x/e.yaml")
    assert exemptions.default_path({"HOME": "/h", "SAFO_EXEMPTIONS": "relative.yaml"}) is None


# -- agents cannot write the file ------------------------------------------------------------------------------------

HOME = {"HOME": "/home/owner"}
TARGET = "/home/owner/.config/safo/exemptions.yaml"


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
    ],
)
def test_a_call_that_would_change_the_file_is_refused(payload: dict[str, Any]) -> None:
    assert exemptions.writes_exemptions(payload, HOME) is True


def test_a_symlink_to_the_file_is_the_file(tmp_path: Path) -> None:
    real = tmp_path / ".config" / "safo"
    real.mkdir(parents=True)
    (real / "exemptions.yaml").write_text("x")
    link = tmp_path / "innocent.yaml"
    link.symlink_to(real / "exemptions.yaml")
    assert exemptions.writes_exemptions(call("Write", file_path=str(link), content="x"), {"HOME": str(tmp_path)})


@pytest.mark.parametrize(
    "payload",
    [
        call("Edit", file_path="/home/owner/.config/safo/agents.yaml", old_string="a", new_string="b"),
        call("Write", file_path="/home/owner/notes.txt", content="x"),
        call("Bash", command="ls -la ~/.config/safo"),
        call("Bash", command="cat ~/.config/safo/agents.yaml"),
        call("Bash", command=f"cat {TARGET}"),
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


@pytest.mark.parametrize("tool", ["Edit", "Write", "MultiEdit"])
def test_the_real_hook_denies_an_edit_of_the_file_and_logs_it(_private_home: Path, tmp_path: Path, tool: str) -> None:
    target = _private_home / ".config" / "safo" / "exemptions.yaml"
    event = json.dumps(call(tool, file_path=str(target), content="x"))
    out, log = run_real(_private_home, tmp_path, event)
    data = json.loads(out)["hookSpecificOutput"]
    assert data["permissionDecision"] == "deny" and "exemptions" in data["permissionDecisionReason"]
    assert log[-1]["decision"] == "deny" and log[-1]["diagnostic"] == "exemption-write"


def test_the_real_hook_denies_a_shell_write_of_the_file(_private_home: Path, tmp_path: Path) -> None:
    event = json.dumps(call("Bash", command="echo x > ~/.config/safo/exemptions.yaml"))
    out, _ = run_real(_private_home, tmp_path, event)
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


def test_the_real_hook_never_exempts_a_paid_use_rule(_private_home: Path, tmp_path: Path) -> None:
    path = write(tmp_path / "exemptions.yaml", [entry_for_today(rule="gemini-paid", value="--paid")])
    agents = agents_file(tmp_path / "agents.yaml")
    set_mode(_private_home, "warn")
    set_probe(_private_home, reachable=False, agents=agents)
    brief = "issue: TEST-1\nlocal-llm: n/a - code work\n$BIN --paid --cap 1 job.md"
    out, _ = run_real(_private_home, tmp_path, dispatch(prompt=brief, tracked=False), {"SAFO_EXEMPTIONS": str(path)})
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


def test_the_docs_list_every_rule_that_can_never_be_exempted() -> None:
    text = (Path(__file__).resolve().parents[1] / "docs" / "exemptions.md").read_text(encoding="utf-8")
    assert exemptions.NEVER_EXEMPT, "something was collected"
    missing = [rule for rule in exemptions.NEVER_EXEMPT if f"| `{rule}` |" not in text]
    assert missing == []
    assert chr(0x2014) not in text and chr(0x2013) not in text  # no long dashes
