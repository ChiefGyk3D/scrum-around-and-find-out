# SPDX-License-Identifier: Apache-2.0
"""#1084: `safo exempt add|list|remove` needs a real terminal and a key signature, and writes only what verifies."""

from __future__ import annotations

import datetime as dt
import io
import os
import stat
from pathlib import Path
from typing import Any

import pytest
import yaml

from meterdata import NOW
from safo import cli, exemptions, geminisign
from safo import hooks as dispatch_hooks
from safo.gemini import RefusedError
from safo.modes import approve, exempt
from test_exemptions_1084 import armor_for, stand_in_verify


class Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


@pytest.fixture
def signed(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """A terminal, one enrolled key that answers on request, and the stand-in verifier. Returns the payloads covered."""
    covered: list[str] = []
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(exempt, "_agent_ancestor", lambda *a, **k: False)  # the test run is itself under an agent
    monkeypatch.setattr(geminisign, "verify", stand_in_verify)
    monkeypatch.setattr(approve, "_scan_candidates", lambda ctx, args: ([("/k", "key-a", None)], []))

    def first(ctx: Any, candidates: Any, skipped: Any, payload: bytes, env: Any, expiry: Any) -> str:
        covered.append(payload.decode("ascii"))
        return armor_for(payload.decode("ascii"))

    monkeypatch.setattr(approve, "_sign_first", first)
    monkeypatch.setattr(approve, "_signing_environment", lambda *a, **k: {})
    return covered


def run(tmp_path: Path, *argv: str, answers: str = "", tty: bool = True) -> tuple[int, str, str]:
    out, err = (Terminal() if tty else io.StringIO()), io.StringIO()
    env = {"HOME": str(tmp_path), "SAFO_EXEMPTIONS": str(tmp_path / "exemptions.yaml")}
    code = cli.main(
        ["exempt", *argv],
        env=env,
        out=out,
        err=err,
        stdin=Terminal(answers) if tty else io.StringIO(answers),
        now=NOW,
    )
    return code, out.getvalue(), err.getvalue()


ADD = ("add", "--rule", "no-issue", "--contains", "web-fetch helper", "--reason", "public pages only")
FILE = "exemptions.yaml"
DIGEST = "ab" * 32


def stored(tmp_path: Path) -> exemptions.Loaded:
    return exemptions.load(tmp_path / FILE, NOW.date())


def state(tmp_path: Path) -> exemptions.State:
    return exemptions.load_state(exemptions.state_path(tmp_path / FILE))


def verdict() -> dispatch_hooks.Verdict:
    return dispatch_hooks.Verdict(("no-issue",), ("why",), "sonnet", False, False)


def test_add_writes_an_entry_the_guard_side_honors(tmp_path: Path, signed: list[str]) -> None:
    code, out, err = run(tmp_path, *ADD, "--days", "10", answers="y\n")
    assert code == 0, err
    path = tmp_path / FILE
    assert path.stat().st_mode & 0o777 == 0o600
    loaded = stored(tmp_path)
    assert len(loaded.entries) == 1 and loaded.entries[0].expires == NOW.date() + dt.timedelta(days=10)
    assert loaded.manifest is not None and loaded.manifest.idents == (loaded.entries[0].ident,)
    assert signed == [loaded.manifest.payload()]  # the key covered exactly the manifest that was stored
    assert state(tmp_path).generation == loaded.manifest.generation == 1
    assert exemptions.state_path(path).stat().st_mode & 0o777 == 0o600
    assert "read back and verified" in out
    result = exemptions.apply(verdict(), "use the web-fetch helper", {}, NOW.date(), path=path)
    assert result.exempted == ("no-issue",)


def test_a_second_add_keeps_a_private_backup_in_its_directory_and_raises_the_generation(
    tmp_path: Path, signed: list[str]
) -> None:
    assert run(tmp_path, *ADD, answers="y\n")[0] == 0
    more = ("add", "--rule", "no-local-step", "--issue", "acme/widgets#5", "--reason", "r")
    code, out, _ = run(tmp_path, *more, answers="y\n")
    assert code == 0 and "backup:" in out
    folder = exemptions.backup_dir(tmp_path / FILE)
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    backups = list(folder.iterdir())
    assert len(backups) == 1 and backups[0].stat().st_mode & 0o777 == 0o600
    assert not [p for p in tmp_path.iterdir() if ".bak-" in p.name]  # nothing left beside the file
    loaded = stored(tmp_path)
    assert len(loaded.entries) == 2 and loaded.manifest is not None and loaded.manifest.generation == 2
    assert state(tmp_path).generation == 2


def test_add_needs_a_terminal_and_signs_nothing_without_one(tmp_path: Path, signed: list[str]) -> None:
    code, _, err = run(tmp_path, *ADD, answers="y\n", tty=False)
    assert code != 0 and "real terminal" in err and not signed and not (tmp_path / FILE).exists()


def test_add_declined_writes_nothing(tmp_path: Path, signed: list[str]) -> None:
    code, _, _ = run(tmp_path, *ADD, answers="n\n")
    assert code != 0 and not signed and not (tmp_path / FILE).exists()


def test_a_key_that_does_not_answer_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, signed: list[str]
) -> None:
    def refuse(*args: object) -> str:
        raise RefusedError("ssh-keygen did not sign; no touch")

    monkeypatch.setattr(approve, "_sign_first", refuse)
    code, _, err = run(tmp_path, *ADD, answers="y\n")
    assert code != 0 and "nothing was written" in err and not (tmp_path / FILE).exists()


@pytest.mark.parametrize("rule", exemptions.NEVER_EXEMPT)
def test_add_refuses_a_never_exempt_rule(tmp_path: Path, signed: list[str], rule: str) -> None:
    code, _, err = run(tmp_path, "add", "--rule", rule, "--contains", "x", "--reason", "r", answers="y\n")
    assert code != 0 and "never exemptable" in err and not signed


@pytest.mark.parametrize("rule", exemptions.DIGEST_ONLY)
@pytest.mark.parametrize("scope", [["--contains", "x"], ["--issue", "acme/widgets#5"]])
def test_add_refuses_an_issue_or_substring_scope_for_a_paid_use_rule(
    tmp_path: Path, signed: list[str], rule: str, scope: list[str]
) -> None:
    code, _, err = run(tmp_path, "add", "--rule", rule, *scope, "--reason", "r", answers="y\n")
    assert code != 0 and "one exact brief only" in err and not signed and not (tmp_path / FILE).exists()


@pytest.mark.parametrize("rule", exemptions.DIGEST_ONLY)
def test_add_accepts_a_digest_scope_for_a_paid_use_rule_and_says_it_is_one_shot(
    tmp_path: Path, signed: list[str], rule: str
) -> None:
    code, out, err = run(tmp_path, "add", "--rule", rule, "--digest", DIGEST, "--reason", "r", answers="y\n")
    assert code == 0, err
    assert "one-shot" in out
    assert [e.rule for e in stored(tmp_path).entries] == [rule]


@pytest.mark.parametrize(
    "argv",
    [
        ["--rule", "no-issue", "--reason", "r", "--contains", "x", "--days", "31"],
        ["--rule", "no-issue", "--reason", "r", "--contains", "x", "--days", "0"],
        ["--rule", "no-issue", "--reason", "r", "--contains", "x" * 201],
        ["--rule", "no-issue", "--reason", "r", "--issue", "not-a-ref"],
        ["--rule", "no-issue", "--reason", "r", "--digest", "abc"],
        ["--rule", "no-issue", "--contains", "x"],  # no reason
        ["--rule", "no-issue", "--reason", "r"],  # no scope
        ["--rule", "bogus", "--reason", "r", "--contains", "x"],
    ],
)
def test_add_refuses_a_bad_scope_or_term(tmp_path: Path, signed: list[str], argv: list[str]) -> None:
    code, _, _ = run(tmp_path, "add", *argv, answers="y\n")
    assert code != 0 and not signed and not (tmp_path / FILE).exists()


def test_add_refuses_to_build_on_an_invalid_file(tmp_path: Path, signed: list[str]) -> None:
    (tmp_path / FILE).write_text("exemptions: [unclosed")
    (tmp_path / FILE).chmod(0o600)
    code, _, err = run(tmp_path, *ADD, answers="y\n")
    assert code != 0 and "not usable" in err and not signed


def test_add_refuses_to_bless_a_file_whose_manifest_does_not_verify(tmp_path: Path, signed: list[str]) -> None:
    assert run(tmp_path, *ADD, answers="y\n")[0] == 0
    path = tmp_path / FILE
    path.write_text(path.read_text().replace("generation: 1", "generation: 9"))
    before = len(signed)
    code, _, err = run(tmp_path, "add", "--rule", "no-local-step", "--contains", "y", "--reason", "r", answers="y\n")
    assert code != 0 and "does not verify" in err and len(signed) == before


def test_add_does_not_bless_an_entry_the_manifest_never_listed(tmp_path: Path, signed: list[str]) -> None:
    assert run(tmp_path, *ADD, answers="y\n")[0] == 0
    path = tmp_path / FILE
    data = yaml.safe_load(path.read_text())
    data["exemptions"].append({**data["exemptions"][0], "value": "injected", "nonce": "e" * 32})
    path.write_text(yaml.safe_dump(data, sort_keys=False))
    other = ("add", "--rule", "no-local-step", "--contains", "y", "--reason", "r")
    assert run(tmp_path, *other, answers="y\n")[0] == 0
    assert [e.value for e in stored(tmp_path).everything] == ["web-fetch helper", "y"]


def test_list_shows_state_and_needs_no_terminal(tmp_path: Path, signed: list[str]) -> None:
    assert run(tmp_path, *ADD, answers="y\n")[0] == 0
    code, out, _ = run(tmp_path, "list", tty=False)
    assert code == 0 and "[valid]" in out and "public pages only" in out and "generation 1" in out
    path = tmp_path / FILE
    path.write_text(path.read_text().replace("public pages only", "changed reason"))
    assert "not in the signed manifest" in run(tmp_path, "list", tty=False)[1]  # a hand edit shows as ignored


def test_list_shows_a_one_shot_entry_and_a_rolled_back_file(tmp_path: Path, signed: list[str]) -> None:
    code, _, _ = run(tmp_path, "add", "--rule", "gemini-paid", "--digest", DIGEST, "--reason", "r", answers="y\n")
    assert code == 0
    assert "one-shot: needs safo exempt use" in run(tmp_path, "list", tty=False)[1]
    exemptions.pin(exemptions.state_path(tmp_path / FILE), 5)
    assert "rolled back" in run(tmp_path, "list", tty=False)[1]


def test_list_reports_an_invalid_file_and_an_absent_one(tmp_path: Path) -> None:
    assert "nothing is exempted" in run(tmp_path, "list", tty=False)[1]
    (tmp_path / FILE).write_text("- nope\n")
    (tmp_path / FILE).chmod(0o600)
    code, out, _ = run(tmp_path, "list", tty=False)
    assert code == 1 and "NO exemption applies" in out


def test_remove_needs_a_terminal_and_a_key_and_removes_one_entry(tmp_path: Path, signed: list[str]) -> None:
    assert run(tmp_path, *ADD, answers="y\n")[0] == 0
    ident = stored(tmp_path).entries[0].short
    assert run(tmp_path, "remove", ident, answers="y\n", tty=False)[0] != 0
    assert len(stored(tmp_path).entries) == 1
    before = len(signed)
    assert run(tmp_path, "remove", "zzzzzz", answers="y\n")[0] != 0
    assert run(tmp_path, "remove", ident, answers="n\n")[0] != 0
    assert len(signed) == before
    code, _, _ = run(tmp_path, "remove", ident, answers="y\n")
    assert code == 0 and len(signed) == before + 1 and stored(tmp_path).entries == ()
    manifest = stored(tmp_path).manifest
    assert manifest is not None and manifest.generation == 2


def test_a_removed_entry_does_not_come_back_from_a_backup_or_an_older_file(tmp_path: Path, signed: list[str]) -> None:
    assert run(tmp_path, *ADD, answers="y\n")[0] == 0
    path = tmp_path / FILE
    older = path.read_text()
    assert run(tmp_path, "remove", stored(tmp_path).entries[0].short, answers="y\n")[0] == 0
    brief = "use the web-fetch helper"
    assert exemptions.apply(verdict(), brief, {}, NOW.date(), path=path).exempted == ()
    backup = next(exemptions.backup_dir(path).iterdir())  # the copy the remove kept
    for restored in (older, backup.read_text()):
        path.write_text(restored)
        path.chmod(0o600)
        out = exemptions.apply(verdict(), brief, {}, NOW.date(), path=path)
        assert out.exempted == () and out.verdict.rules == ("no-issue",)
        assert out.notices[-1] == (exemptions.NOTICE_ROLLED_BACK, "exemption-ignored")


def test_the_command_is_registered_and_known_to_the_guard() -> None:
    from safo.modes import hooks as hooks_mode
    from safo.modes import load_all

    assert "exempt" in load_all() and "exempt" in hooks_mode.TOP_LEVEL_COMMANDS


def test_add_recreates_a_missing_state_file(tmp_path: Path, signed: list[str]) -> None:
    assert run(tmp_path, *ADD, answers="y\n")[0] == 0
    exemptions.state_path(tmp_path / FILE).unlink()
    more = ("add", "--rule", "no-local-step", "--contains", "y", "--reason", "r")
    assert run(tmp_path, *more, answers="y\n")[0] == 0
    assert state(tmp_path).generation == 2 and len(stored(tmp_path).entries) == 2


def test_add_and_remove_refuse_when_the_state_file_is_missing_past_the_first_generation(
    tmp_path: Path, signed: list[str]
) -> None:
    assert run(tmp_path, *ADD, answers="y\n")[0] == 0
    more = ("add", "--rule", "no-local-step", "--contains", "y", "--reason", "r")
    assert run(tmp_path, *more, answers="y\n")[0] == 0  # generation 2
    exemptions.state_path(tmp_path / FILE).unlink()  # the pin is gone
    before, count = (tmp_path / FILE).read_bytes(), len(signed)
    code, _, err = run(tmp_path, *ADD[:4], "other text", *ADD[5:], answers="y\n")
    assert code != 0 and "state file is missing" in err
    code, _, err = run(tmp_path, "remove", stored(tmp_path).entries[0].short, answers="y\n")
    assert code != 0 and "state file is missing" in err
    assert (tmp_path / FILE).read_bytes() == before and len(signed) == count


def test_list_says_when_the_state_file_is_missing_and_everything_is_off(tmp_path: Path, signed: list[str]) -> None:
    assert run(tmp_path, *ADD, answers="y\n")[0] == 0
    more = ("add", "--rule", "no-local-step", "--contains", "y", "--reason", "r")
    assert run(tmp_path, *more, answers="y\n")[0] == 0
    exemptions.state_path(tmp_path / FILE).unlink()
    code, out, _ = run(tmp_path, "list", tty=False)
    assert code == 1 and "state file is missing" in out and "NO exemption applies" in out


# -- round 3: a rolled-back file is never signed again ---------------------------------------------------------------


def _paid(tmp_path: Path) -> list[str]:
    argv = ("add", "--rule", "gemini-paid", "--digest", DIGEST, "--reason", "this brief")
    assert run(tmp_path, *argv, answers="y\n")[0] == 0
    return [e.short for e in stored(tmp_path).entries]


def test_an_add_after_a_rollback_is_refused_so_removed_and_used_entries_stay_gone(
    tmp_path: Path, signed: list[str]
) -> None:
    """The reproduction: add a one-shot entry, keep its bytes, use it up, remove it, put the old bytes back."""
    path = tmp_path / FILE
    (entry_id,) = _paid(tmp_path)
    old_bytes = path.read_bytes()
    assert run(tmp_path, "remove", entry_id, answers="y\n")[0] == 0
    path.write_bytes(old_bytes)
    path.chmod(0o600)
    signed_before = len(signed)
    code, out, err = run(tmp_path, "add", "--rule", "no-local-step", "--contains", "x", "--reason", "r", answers="y\n")
    assert code != 0 and "rolled back" in err and "newest backup" in err
    assert len(signed) == signed_before  # the key was never asked
    assert path.read_bytes() == old_bytes and "Type y" not in out
    code, _, err = run(tmp_path, "remove", entry_id, answers="y\n")
    assert code != 0 and "rolled back" in err and len(signed) == signed_before


def test_the_confirmation_lists_every_entry_the_signature_carries(tmp_path: Path, signed: list[str]) -> None:
    for number in range(30):  # more than 40 lines of carried-over entries
        argv = ("add", "--rule", "no-issue", "--contains", f"text {number}", "--reason", f"reason number {number}")
        assert run(tmp_path, *argv, answers="y\n")[0] == 0
    ids = [e.short for e in stored(tmp_path).entries]
    code, out, _ = run(tmp_path, "add", "--rule", "no-local-step", "--contains", "new", "--reason", "r", answers="y\n")
    assert code == 0 and len(ids) == 30
    assert all(f"keep {entry_id}" in out for entry_id in ids)
    assert all(f"reason number {number}" in out for number in range(30))
    code, out, _ = run(tmp_path, "remove", ids[0], answers="y\n")
    assert code == 0 and all(f"keep {entry_id}" in out for entry_id in ids[1:])


def test_expired_entries_are_dropped_by_the_next_change_and_do_not_count_against_the_cap(
    tmp_path: Path, signed: list[str]
) -> None:
    assert run(tmp_path, *ADD, answers="y\n")[0] == 0
    later = NOW + dt.timedelta(days=9)  # past the 7 day expiry
    code = cli.main(
        ["exempt", "add", "--rule", "no-local-step", "--contains", "y", "--reason", "r"],
        env={"HOME": str(tmp_path), "SAFO_EXEMPTIONS": str(tmp_path / FILE)},
        out=Terminal(),
        err=io.StringIO(),
        stdin=Terminal("y\n"),
        now=later,
    )
    assert code == 0
    assert [e.rule for e in exemptions.load(tmp_path / FILE, later.date()).everything] == ["no-local-step"]


# -- round 3: an agent session cannot sign ---------------------------------------------------------------------------


@pytest.mark.parametrize("marker", ["CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT"])
@pytest.mark.parametrize("action", ["add", "remove"])
def test_add_and_remove_refuse_inside_an_agent_session(
    tmp_path: Path, signed: list[str], marker: str, action: str
) -> None:
    assert run(tmp_path, *ADD, answers="y\n")[0] == 0
    before, count = (tmp_path / FILE).read_bytes(), len(signed)
    argv = ADD if action == "add" else ("remove", stored(tmp_path).entries[0].short)
    env = {"HOME": str(tmp_path), "SAFO_EXEMPTIONS": str(tmp_path / FILE), marker: "1"}
    err = io.StringIO()
    code = cli.main(["exempt", *argv], env=env, out=Terminal(), err=err, stdin=Terminal("y\n"), now=NOW)
    assert code != 0 and "agent session" in err.getvalue()
    assert (tmp_path / FILE).read_bytes() == before and len(signed) == count


def test_list_still_works_inside_an_agent_session(tmp_path: Path, signed: list[str]) -> None:
    assert run(tmp_path, *ADD, answers="y\n")[0] == 0
    env = {"HOME": str(tmp_path), "SAFO_EXEMPTIONS": str(tmp_path / FILE), "CLAUDECODE": "1"}
    out = io.StringIO()
    assert cli.main(["exempt", "list"], env=env, out=out, err=io.StringIO(), now=NOW) == 0


def _proc(root: Path, pid: int, parent: int, comm: str, argv: tuple[str, ...] = (), exe: str = "") -> None:
    folder = root / str(pid)
    folder.mkdir(parents=True)
    (folder / "stat").write_text(f"{pid} ({comm}) S {parent} 1 1 0\n")
    (folder / "comm").write_text(comm + "\n")
    (folder / "cmdline").write_bytes(b"\0".join(a.encode() for a in argv))
    if exe:
        (folder / "exe").symlink_to(exe)


def test_the_ancestor_walk_finds_the_claude_cli_and_refuses_an_unreadable_chain(tmp_path: Path) -> None:
    root = tmp_path / "proc"
    _proc(root, 500, 400, "python3", ("python3", "-m", "safo"))
    _proc(root, 400, 300, "bash", ("-bash",))
    _proc(root, 300, 200, "2.1.5", ("2.1.5",), "/home/u/.local/share/claude/versions/2.1.5")
    _proc(root, 200, 1, "tmux", ("tmux",))
    assert exempt._agent_ancestor(str(root), 500) is True  # a claude binary, named by its install directory
    (root / "300" / "exe").unlink()
    (root / "300" / "exe").symlink_to("/usr/bin/zsh")
    (root / "300" / "comm").write_text("zsh\n")
    (root / "300" / "cmdline").write_bytes(b"zsh")
    assert exempt._agent_ancestor(str(root), 500) is False  # a plain login chain
    (root / "400" / "stat").unlink()
    assert exempt._agent_ancestor(str(root), 500) is True  # unreadable: refuse
    assert exempt._agent_ancestor(str(tmp_path / "missing"), 500) is True


@pytest.mark.parametrize("argv", [("node", "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js"), ("claude",)])
def test_the_claude_cli_is_recognized_by_name_or_script(tmp_path: Path, argv: tuple[str, ...]) -> None:
    root = tmp_path / "proc"
    _proc(root, 500, 400, "python3")
    _proc(root, 400, 1, argv[0], argv)
    assert exempt._agent_ancestor(str(root), 500) is True


def test_the_touch_prompt_shows_what_is_signed(
    tmp_path: Path, signed: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    shown: list[tuple[Any, ...]] = []
    monkeypatch.setattr(approve, "_signing_environment", lambda *a, **k: shown.append(a) or {})
    argv = ("add", "--rule", "no-issue", "--contains", "needle text", "--reason", "because of this", "--days", "3")
    assert run(tmp_path, *argv, answers="y\n")[0] == 0
    label, digest = shown[0][1], shown[0][2]
    order = [label.index(word) for word in ("no-issue", "3d", "substring", "needle text", "because of this")]
    assert order == sorted(order)  # rule and days, then the scope kind and value, then the reason
    assert len(digest) == 64  # the dialog shows its first 12 characters beside the expiry


# -- round 3: one digest is one exact dispatch -----------------------------------------------------------------------


def test_the_digest_command_prints_the_digest_the_guard_compares(tmp_path: Path) -> None:
    brief = tmp_path / "brief.txt"
    brief.write_text("issue: a/b#1\nrun it\n")
    code, out, _ = run(
        tmp_path, "digest", "--brief-file", str(brief), "--model", "sonnet", "--subagent-type", "general"
    )
    assert code == 0
    assert out.strip() == exemptions.brief_digest("issue: a/b#1\nrun it\n", "sonnet", "general")
    assert out.strip() != exemptions.brief_digest("issue: a/b#1\nrun it\n")  # the model and type are part of it
    assert run(tmp_path, "digest")[0] != 0


def test_add_with_a_brief_file_scopes_to_the_prompt_model_and_subagent_type(tmp_path: Path, signed: list[str]) -> None:
    brief = tmp_path / "brief.txt"
    brief.write_text("run it")
    argv = ("add", "--rule", "gemini-paid", "--brief-file", str(brief), "--model", "sonnet", "--subagent-type", "g")
    assert run(tmp_path, *argv, "--reason", "r", answers="y\n")[0] == 0
    (entry,) = stored(tmp_path).entries
    assert entry.value == exemptions.brief_digest("run it", "sonnet", "g")


@pytest.mark.parametrize("action", ["add", "remove"])
def test_add_and_remove_refuse_when_the_process_tree_shows_the_claude_cli(
    tmp_path: Path, signed: list[str], monkeypatch: pytest.MonkeyPatch, action: str
) -> None:
    assert run(tmp_path, *ADD, answers="y\n")[0] == 0
    count = len(signed)
    monkeypatch.setattr(exempt, "_agent_ancestor", lambda *a, **k: True)
    argv = ADD if action == "add" else ("remove", stored(tmp_path).entries[0].short)
    code, _, err = run(tmp_path, *argv, answers="y\n")
    assert code != 0 and "agent session" in err and len(signed) == count


def test_a_long_scope_value_is_capped_in_the_prompt_and_the_digest_covers_the_whole(
    tmp_path: Path, signed: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    shown: list[tuple[Any, ...]] = []
    monkeypatch.setattr(approve, "_signing_environment", lambda *a, **k: shown.append(a) or {})
    long_value = "a" * 90 + "TAIL"
    argv = ("add", "--rule", "no-issue", "--contains", long_value, "--reason", "r", "--days", "3")
    assert run(tmp_path, *argv, answers="y\n")[0] == 0
    label = shown[0][1]
    assert "a" * 57 + "..." in label and "TAIL" not in label and "a" * 61 not in label
    assert len(shown[0][2]) == 64 and shown[0][2] == __import__("hashlib").sha256(signed[0].encode()).hexdigest()


@pytest.mark.parametrize("flag", ["--contains", "--reason"])
@pytest.mark.parametrize("char", ["\u202e", "\u200b", "\u2028", "\u0085"])
def test_add_rejects_hidden_characters_before_asking_the_key(
    tmp_path: Path, signed: list[str], flag: str, char: str
) -> None:
    argv = ["add", "--rule", "no-issue", "--contains", "needle", "--reason", "why"]
    argv[argv.index(flag) + 1] = f"vis{char}ible"
    code, _, err = run(tmp_path, *argv, answers="y\n")
    assert code != 0 and "invisible" in err and signed == []


@pytest.mark.parametrize("env", [{"CLAUDE_PID": "123"}, {"CLAUDE_CODE_SESSION_ID": "x"}, {"CLAUDE_FOO": "1"}])
def test_a_session_that_removed_the_two_known_markers_is_still_refused(
    tmp_path: Path, signed: list[str], env: dict[str, str]
) -> None:
    """The setsid shape: `env -u CLAUDECODE -u CLAUDE_CODE_ENTRYPOINT` leaves the other CLAUDE variables."""
    full = {"HOME": str(tmp_path), "SAFO_EXEMPTIONS": str(tmp_path / FILE), **env}
    err = io.StringIO()
    code = cli.main(["exempt", *ADD], env=full, out=Terminal(), err=err, stdin=Terminal("y\n"), now=NOW)
    assert code != 0 and "agent session" in err.getvalue() and signed == []


def test_a_walk_that_includes_the_start_judges_the_named_process_itself(tmp_path: Path) -> None:
    root = tmp_path / "proc"
    _proc(root, 4242, 1, "claude", ("claude",))
    assert exempt._agent_ancestor(str(root), 4242, include_start=True) is True
    assert exempt._agent_ancestor(str(root), 4242) is False  # without include_start the process itself is skipped


# -- round 5: a change signed against an older generation is refused, not written -------------------------------------


def manifest_generation(tmp_path: Path) -> int:
    manifest = stored(tmp_path).manifest
    assert manifest is not None
    return manifest.generation


def _interleave(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, other: tuple[str, ...]) -> None:
    """Run `other` as a complete second command right after the next command has read the file (before it prompts)."""
    real = exempt._load_for_change
    state_box = {"armed": True}

    def load_then_let_another_change_win(path: Path, today: dt.date) -> Any:
        result = real(path, today)
        if state_box["armed"]:
            state_box["armed"] = False
            assert run(tmp_path, *other, answers="y\n")[0] == 0
        return result

    monkeypatch.setattr(exempt, "_load_for_change", load_then_let_another_change_win)


def test_a_stale_add_cannot_restore_an_entry_a_removal_just_deleted(
    tmp_path: Path, signed: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    assert run(tmp_path, *ADD, answers="y\n")[0] == 0
    first = stored(tmp_path).entries[0]
    _interleave(monkeypatch, tmp_path, ("remove", first.short))
    more = ("add", "--rule", "no-local-step", "--contains", "second", "--reason", "r")
    code, _, err = run(tmp_path, *more, answers="y\n")
    assert code != 0 and "changed" in err and "Run it again" in err
    after = stored(tmp_path)
    assert [e.ident for e in after.everything] == []  # the removed entry stays removed, the stale add wrote nothing
    assert manifest_generation(tmp_path) == 2 and state(tmp_path).generation == 2


def test_a_stale_remove_cannot_drop_an_entry_a_newer_add_just_signed(
    tmp_path: Path, signed: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    assert run(tmp_path, *ADD, answers="y\n")[0] == 0
    first = stored(tmp_path).entries[0]
    _interleave(monkeypatch, tmp_path, ("add", "--rule", "no-local-step", "--contains", "second", "--reason", "r"))
    code, _, err = run(tmp_path, "remove", first.short, answers="y\n")
    assert code != 0 and "changed" in err
    assert sorted(e.rule for e in stored(tmp_path).entries) == ["no-issue", "no-local-step"]
    assert manifest_generation(tmp_path) == 2


def test_a_change_with_no_competing_change_still_writes(tmp_path: Path, signed: list[str]) -> None:
    assert run(tmp_path, *ADD, answers="y\n")[0] == 0
    more = ("add", "--rule", "no-local-step", "--contains", "second", "--reason", "r")
    assert run(tmp_path, *more, answers="y\n")[0] == 0
    assert manifest_generation(tmp_path) == 2


# -- round 6: the touch at use ----------------------------------------------------------------------------------------

BRIEF_TEXT = "issue: a/b#1\nrun the paid thing\n"


def _paid_entry_for(tmp_path: Path, rule: str = "gemini-paid") -> str:
    brief = tmp_path / "brief.txt"
    brief.write_text(BRIEF_TEXT)
    argv = ("add", "--rule", rule, "--brief-file", str(brief), "--model", "sonnet", "--subagent-type", "g")
    assert run(tmp_path, *argv, "--reason", "this dispatch", answers="y\n")[0] == 0
    return str(brief)


USE = ("use", "--rule", "gemini-paid", "--model", "sonnet", "--subagent-type", "g", "--brief-file")


def test_use_signs_one_dispatch_and_the_guard_honors_the_token_once(tmp_path: Path, signed: list[str]) -> None:
    brief = _paid_entry_for(tmp_path)
    code, out, _ = run(tmp_path, *USE, brief, answers="y\n")
    assert code == 0 and "signed" in out
    entry = stored(tmp_path).entries[0]
    folder = exemptions.use_dir(tmp_path / FILE)
    (token,) = list(folder.iterdir())
    data = yaml.safe_load(token.read_text())
    assert stat.S_IMODE(token.stat().st_mode) == 0o600 and stat.S_IMODE(folder.stat().st_mode) == 0o700
    assert data["entry"] == entry.ident and data["rule"] == "gemini-paid" and data["value"] == entry.value
    assert data["request"] == exemptions.brief_digest(BRIEF_TEXT, "sonnet", "g")
    assert signed[-1] == exemptions.use_payload(**{k: v for k, v in data.items() if k != "signature"})
    # the guard, at the time of the touch, honors it for that exact request and for nothing else
    kinds = {"model": "sonnet", "subagent_type": "g"}
    path = tmp_path / FILE
    first = exemptions.apply(verdict_for("gemini-paid"), BRIEF_TEXT, {}, NOW.date(), path=path, now=NOW, **kinds)
    assert first.exempted == ("gemini-paid",) and not token.exists()
    again = exemptions.apply(verdict_for("gemini-paid"), BRIEF_TEXT, {}, NOW.date(), path=path, now=NOW, **kinds)
    assert again.exempted == ()


def verdict_for(*rules: str) -> dispatch_hooks.Verdict:
    return dispatch_hooks.Verdict(rules, tuple("why" for _ in rules), "sonnet", False, False)


def test_use_shows_what_is_exempted_in_the_prompt_in_reading_order(
    tmp_path: Path, signed: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    brief = _paid_entry_for(tmp_path)
    shown: list[tuple[Any, ...]] = []
    monkeypatch.setattr(approve, "_signing_environment", lambda *a, **k: shown.append(a) or {})
    code, out, _ = run(tmp_path, *USE, brief, answers="y\n")
    assert code == 0
    entry = stored(tmp_path).entries[0]
    label, digest = shown[0][1], shown[0][2]
    order = [label.index(word) for word in ("gemini-paid", "digest", entry.value[:20], entry.short)]
    assert order == sorted(order) and len(digest) == 64
    assert entry.value in out and "one use" in out  # the terminal shows the full value before the touch


@pytest.mark.parametrize(
    ("argv", "words"),
    [
        (("use", "--rule", "no-issue", "--digest", DIGEST), "one-shot rules"),
        (("use", "--rule", "gemini-paid", "--contains", "x"), "needs the dispatch"),
        (("use", "--rule", "gemini-paid"), "needs the dispatch"),
        (("use", "--rule", "gemini-paid", "--digest", DIGEST), "no live exemption"),
    ],
)
def test_use_refuses_what_it_cannot_sign(tmp_path: Path, signed: list[str], argv: tuple[str, ...], words: str) -> None:
    code, _, err = run(tmp_path, *argv, answers="y\n")
    assert code != 0 and words in err and signed == []


def test_use_needs_a_terminal_an_answer_and_no_agent_session(tmp_path: Path, signed: list[str]) -> None:
    brief = _paid_entry_for(tmp_path)
    count = len(signed)
    assert run(tmp_path, *USE, brief, answers="y\n", tty=False)[0] != 0
    assert run(tmp_path, *USE, brief, answers="n\n")[0] != 0
    env = {"HOME": str(tmp_path), "SAFO_EXEMPTIONS": str(tmp_path / FILE), "CLAUDE_PID": "1"}
    err = io.StringIO()
    code = cli.main(["exempt", *USE, brief], env=env, out=Terminal(), err=err, stdin=Terminal("y\n"), now=NOW)
    assert code != 0 and "agent session" in err.getvalue()
    assert len(signed) == count and not exemptions.use_dir(tmp_path / FILE).exists()


def test_use_refuses_a_rolled_back_file(tmp_path: Path, signed: list[str]) -> None:
    brief = _paid_entry_for(tmp_path)
    exemptions.pin(exemptions.state_path(tmp_path / FILE), 9)
    code, _, err = run(tmp_path, *USE, brief, answers="y\n")
    assert code != 0 and "rolled back" in err


def test_use_clears_old_tokens_but_not_fresh_ones(tmp_path: Path, signed: list[str]) -> None:
    brief = _paid_entry_for(tmp_path)
    assert run(tmp_path, *USE, brief, answers="y\n")[0] == 0
    folder = exemptions.use_dir(tmp_path / FILE)
    (fresh,) = list(folder.iterdir())
    old = folder / ("0" * 32 + ".json")
    old.write_text("{}")
    os.utime(old, (1, 1))
    assert run(tmp_path, *USE, brief, answers="y\n")[0] == 0
    names = {p.name for p in folder.iterdir()}
    assert old.name not in names and fresh.name in names and len(names) == 2
