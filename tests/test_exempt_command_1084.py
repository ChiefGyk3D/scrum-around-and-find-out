# SPDX-License-Identifier: Apache-2.0
"""#1084: `safo exempt add|list|remove` needs a real terminal and a key signature, and writes only what verifies."""

from __future__ import annotations

import datetime as dt
import io
import stat
from pathlib import Path
from typing import Any

import pytest
import yaml

from meterdata import NOW
from safo import cli, exemptions, geminisign
from safo import hooks as dispatch_hooks
from safo.gemini import RefusedError
from safo.modes import approve
from test_exemptions_1084 import armor_for, stand_in_verify


class Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


@pytest.fixture
def signed(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """A terminal, one enrolled key that answers on request, and the stand-in verifier. Returns the payloads covered."""
    covered: list[str] = []
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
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


def test_list_shows_a_used_up_entry_and_a_rolled_back_file(tmp_path: Path, signed: list[str]) -> None:
    code, _, _ = run(tmp_path, "add", "--rule", "gemini-paid", "--digest", DIGEST, "--reason", "r", answers="y\n")
    assert code == 0
    ident = stored(tmp_path).entries[0].ident
    exemptions.pin(exemptions.state_path(tmp_path / FILE), 1, (ident,))
    assert "used up (one-shot)" in run(tmp_path, "list", tty=False)[1]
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


def test_add_does_not_revive_a_one_shot_entry_when_the_state_file_is_missing(tmp_path: Path, signed: list[str]) -> None:
    code, _, _ = run(tmp_path, "add", "--rule", "gemini-paid", "--digest", DIGEST, "--reason", "r", answers="y\n")
    assert code == 0
    exemptions.state_path(tmp_path / FILE).unlink()  # whether it was used is now unknown
    code, out, _ = run(tmp_path, *ADD, answers="y\n")
    assert code == 0 and "one-shot entries cannot be shown unused" in out
    assert [e.rule for e in stored(tmp_path).everything] == ["no-issue"]


def test_list_says_when_the_state_file_is_missing_and_everything_is_off(tmp_path: Path, signed: list[str]) -> None:
    code, _, _ = run(tmp_path, "add", "--rule", "gemini-paid", "--digest", DIGEST, "--reason", "r", answers="y\n")
    assert code == 0
    exemptions.state_path(tmp_path / FILE).unlink()
    code, out, _ = run(tmp_path, "list", tty=False)
    assert code == 1 and "state file is missing" in out and "NO exemption applies" in out
