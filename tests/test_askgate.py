# SPDX-License-Identifier: Apache-2.0
"""Unit and adversarial tests for unattended/non-interactive ask-gate fail-fast handoff (#1192, #1017)."""

from __future__ import annotations

import argparse
import datetime as dt
import io
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest

from safo import askgate, askpass, cli, geminisign, keyapproval, leadmerge, trust
from safo.broker import client as broker_client
from safo.context import LocalContext
from safo.errors import ConfigError
from safo.modes import approve, exempt
from safo.modes import merge as merge_mode
from test_lead_merge import ACCOUNT, HEAD, REPO, TOKEN, Rig


@pytest.fixture
def merge_rig(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(merge_mode, "account_home", lambda: ACCOUNT["home"])
    monkeypatch.setattr(trust, "trusted_executable", lambda name: "/fake/gh")


class Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


class PipeTerminal(io.StringIO):
    """Wraps a real OS pipe read-end as a TextIO so `selectors` exercises real blocking timeout."""

    def __init__(self, rfd: int) -> None:
        # Put an affirmative line in the StringIO buffer: if bounded fd reading were bypassed,
        # tests expecting timeout would accidentally read "y\n" and fail loudly.
        super().__init__("y\n")
        self._rfd = rfd

    def fileno(self) -> int:
        return self._rfd

    def isatty(self) -> bool:
        return True


@pytest.mark.parametrize(
    ("env", "expected_var"),
    [
        ({"SAFO_NONINTERACTIVE": "1"}, "SAFO_NONINTERACTIVE"),
        ({"SAFO_NONINTERACTIVE": "true"}, "SAFO_NONINTERACTIVE"),
        ({"SAFO_UNATTENDED": "yes"}, "SAFO_UNATTENDED"),
        ({"SAFO_GOAL_UNATTENDED": "1"}, "SAFO_GOAL_UNATTENDED"),
        ({"NONINTERACTIVE": "on"}, "NONINTERACTIVE"),
        ({"CI": "true"}, "CI"),
        ({"DEBIAN_FRONTEND": "noninteractive"}, "DEBIAN_FRONTEND"),
        # Adversarial unrecognized non-empty value fails closed and never leaks its content.
        ({"SAFO_NONINTERACTIVE": "secret-marker-never-printed"}, "SAFO_NONINTERACTIVE"),
    ],
)
def test_env_unattended_markers_fail_closed_without_leaking_values(env: dict[str, str], expected_var: str) -> None:
    hit = askgate.env_unattended(env)
    assert hit is not None
    var_name, reason = hit
    assert var_name == expected_var
    assert "secret-marker-never-printed" not in reason


@pytest.mark.parametrize("raw", ["", "0", "false", "FALSE", "no", "off", "  "])
def test_falsy_env_values_do_not_force_unattended(raw: str) -> None:
    assert askgate.env_unattended({"SAFO_NONINTERACTIVE": raw, "CI": raw, "NONINTERACTIVE": raw}) is None


def test_handoff_notice_sanitizes_control_characters() -> None:
    notice = askgate.HandoffNotice(
        action="merge\r\n\x1b[31m\x00pr",
        owner_command="gh pr merge 1\n--squash",
        reason="env\tset\x07",
        source="env:CI\n",
    )
    text = notice.format_text()
    assert "\n" not in text and "\r" not in text and "\x00" not in text and "\x07" not in text
    assert "ASK_GATE_HANDOFF:" in text
    assert "OWNER_APPROVAL_REQUIRED:" in text


@pytest.mark.parametrize("bad", ["0", "-1", "0.01", "301", "999999", "nan", "inf", "-inf", "forever"])
def test_prompt_timeout_rejects_invalid_or_unbounded_values(bad: str) -> None:
    with pytest.raises(ConfigError):
        askgate.prompt_timeout({"SAFO_PROMPT_TIMEOUT": bad})


def test_read_line_bounded_times_out_cleanly_on_real_pipe() -> None:
    rfd, wfd = os.pipe()
    try:
        stream = PipeTerminal(rfd)
        start = time.monotonic()
        with pytest.raises(askgate.PromptTimeoutError) as exc_info:
            askgate.read_line_bounded(
                stream,
                timeout=0.08,
                action="test owner prompt",
                owner_command="safo approve --latest",
            )
        elapsed = time.monotonic() - start
        assert elapsed < 1.0
        assert "ASK_GATE_TIMEOUT" in str(exc_info.value)
        assert "denied fail-closed" in str(exc_info.value)
        assert "OWNER_APPROVAL_REQUIRED: safo approve --latest" in str(exc_info.value)
    finally:
        os.close(rfd)
        os.close(wfd)


def test_read_line_bounded_sequential_reads_preserve_subsequent_lines() -> None:
    rfd, wfd = os.pipe()
    try:
        os.write(wfd, b"y\nexplicit owner reason\n")
        stream = PipeTerminal(rfd)
        first = askgate.read_line_bounded(stream, timeout=1.0)
        second = askgate.read_line_bounded(stream, timeout=1.0)
        assert first == "y\n"
        assert second == "explicit owner reason\n"
    finally:
        os.close(rfd)
        os.close(wfd)


def test_read_line_bounded_eof_returns_empty_immediately() -> None:
    rfd, wfd = os.pipe()
    os.close(wfd)
    try:
        stream = PipeTerminal(rfd)
        assert askgate.read_line_bounded(stream, timeout=1.0) == ""
    finally:
        os.close(rfd)


def test_read_line_bounded_overlong_line_fails_closed_without_truncating() -> None:
    """Round 1 Finding 7: overlong input raises ConfigError instead of leaving trailing bytes for the next prompt."""
    # Raw fd path
    rfd, wfd = os.pipe()
    try:
        os.write(wfd, b"A" * 20 + b"\n")
        stream = PipeTerminal(rfd)
        with pytest.raises(ConfigError, match="exceeded maximum length"):
            askgate.read_line_bounded(stream, timeout=1.0, max_bytes=10)
    finally:
        os.close(rfd)
        os.close(wfd)

    # Non-fd StringIO path
    with pytest.raises(ConfigError, match="exceeded maximum length"):
        askgate.read_line_bounded(Terminal("A" * 20 + "\n"), timeout=1.0, max_bytes=10)

    # Round 2 Finding 2: multi-byte UTF-8 counts UTF-8 bytes, not Python characters ("é"*10+"\n" = 21 bytes > 11).
    multibyte = "\u00e9" * 10 + "\n"
    assert len(multibyte) == 11 and len(multibyte.encode("utf-8")) == 21
    with pytest.raises(ConfigError, match="exceeded maximum length"):
        askgate.read_line_bounded(Terminal(multibyte), timeout=1.0, max_bytes=11)

    rfd_u, wfd_u = os.pipe()
    wrapper_u = os.fdopen(rfd_u, "r", encoding="utf-8")
    try:
        os.write(wfd_u, multibyte.encode("utf-8"))
        with pytest.raises(ConfigError, match="exceeded maximum length"):
            askgate.read_line_bounded(wrapper_u, timeout=1.0, max_bytes=11)
    finally:
        wrapper_u.close()
        os.close(wfd_u)


def test_read_line_bounded_drains_buffered_textiowrapper_before_polling_fd() -> None:
    """Round 1 Finding 8: buffered TextIOWrapper lines are consumed before polling the raw fd."""
    rfd, wfd = os.pipe()
    wrapper = os.fdopen(rfd, "r", encoding="utf-8")
    try:
        # Write two lines and read the first via wrapper.readline() so the second sits in TextIOWrapper's buffer
        # while the write-end remains open and silent.
        os.write(wfd, b"first\nsecond\n")
        assert wrapper.readline() == "first\n"
        # Must return the buffered second line immediately instead of hanging/timing out on empty fd.
        assert askgate.read_line_bounded(wrapper, timeout=0.08) == "second\n"
        # Next read on open silent pipe times out cleanly.
        with pytest.raises(askgate.PromptTimeoutError):
            askgate.read_line_bounded(wrapper, timeout=0.08)
        # Overlong line on buffered TextIOWrapper also fails closed.
        os.write(wfd, b"B" * 20 + b"\n")
        with pytest.raises(ConfigError, match="exceeded maximum length"):
            askgate.read_line_bounded(wrapper, timeout=1.0, max_bytes=10)
    finally:
        wrapper.close()
        os.close(wfd)


@pytest.mark.parametrize(
    ("extra_args", "extra_env"),
    [
        (("--non-interactive", "--wait", "600"), {}),
        (("--wait", "600"), {"SAFO_NONINTERACTIVE": "1"}),
        (("--wait", "600"), {"CI": "true"}),
        (("--wait", "600"), {"SAFO_GOAL_UNATTENDED": "1"}),
    ],
)
def test_safo_merge_production_unattended_fails_fast_with_handoff(
    tmp_path: Path, merge_rig: None, extra_args: tuple[str, ...], extra_env: dict[str, str]
) -> None:
    rig = Rig(tmp_path, {REPO: {"stage": "production"}})
    rig.env.update({"GH_TOKEN": TOKEN, **extra_env})
    code, out = rig.go(*extra_args)
    assert code == leadmerge.EXIT["production"]
    assert out.startswith("REFUSED production")
    assert "ASK_GATE_HANDOFF:" in out
    assert f"OWNER_APPROVAL_REQUIRED: gh pr merge 7 -R {REPO} --squash --match-head-commit {HEAD}" in out
    assert TOKEN not in out
    assert rig.gh.calls == []
    assert rig.clock.slept == []

    code_j, out_j = rig.go("--json", *extra_args)
    assert code_j == leadmerge.EXIT["production"]
    data = json.loads(out_j)
    assert data["result"] == "refused" and data["reason"] == "production"
    assert data["handoff"]["owner_command"] == f"gh pr merge 7 -R {REPO} --squash --match-head-commit {HEAD}"
    assert TOKEN not in out_j


def test_safo_merge_confirm_unattended_and_non_tty_fail_closed_never_auto_approve(
    tmp_path: Path, merge_rig: None
) -> None:
    for extra, env in (
        (("--confirm", "--non-interactive"), {}),
        (("--confirm",), {"SAFO_NONINTERACTIVE": "1"}),
        (("--confirm",), {"CI": "true"}),
        (("--confirm",), {}),  # non-TTY io.StringIO streams
    ):
        rig = Rig(tmp_path / f"case-{len(extra)}-{sorted(env)}")  # stage: development
        rig.env.update(env)
        code, out = rig.go(*extra)
        assert code == leadmerge.EXIT["unattended"], out
        assert out.startswith("REFUSED unattended"), out
        assert "ASK_GATE_HANDOFF:" in out
        assert f"gh pr merge 7 -R {REPO} --squash --match-head-commit {HEAD}" in out
        assert TOKEN not in out
        assert rig.gh.calls == []


def test_safo_merge_confirm_interactive_allows_owner_yes_denies_no_and_timeout(tmp_path: Path, merge_rig: None) -> None:
    rig = Rig(tmp_path)
    parser = argparse.ArgumentParser()
    merge_mode.add_arguments(parser)
    args = parser.parse_args(["7", "--repo", REPO, "--head", HEAD, "--confirm"])

    # Owner declines with 'n'.
    out_no = Terminal()
    ctx_no = LocalContext(out_no, rig.env, dt.datetime.now(dt.UTC), run=rig.gh, stdin=Terminal("n\n"))
    assert merge_mode.run_with(ctx_no, args, sleep=rig.clock.sleep, clock=rig.clock) == leadmerge.EXIT["blocked"]
    assert rig.gh.calls == []

    # Interactive timeout denies fail-closed without merging.
    rfd, wfd = os.pipe()
    try:
        out_to = Terminal()
        ctx_to = LocalContext(
            out_to,
            {**rig.env, "SAFO_PROMPT_TIMEOUT": "0.08"},
            dt.datetime.now(dt.UTC),
            run=rig.gh,
            stdin=PipeTerminal(rfd),
        )
        code_to = merge_mode.run_with(ctx_to, args, sleep=rig.clock.sleep, clock=rig.clock)
        assert code_to == leadmerge.EXIT["unattended"]
        assert "ASK_GATE_TIMEOUT" in out_to.getvalue()
        assert rig.gh.calls == []
    finally:
        os.close(rfd)
        os.close(wfd)

    # Interactive owner confirms 'y' -> merges cleanly.
    out_yes = Terminal()
    ctx_yes = LocalContext(out_yes, rig.env, dt.datetime.now(dt.UTC), run=rig.gh, stdin=Terminal("y\n"))
    assert merge_mode.run_with(ctx_yes, args, sleep=rig.clock.sleep, clock=rig.clock) == 0
    assert "MERGED" in out_yes.getvalue()


@pytest.mark.parametrize(
    ("extra_argv", "extra_env"),
    [
        (["--non-interactive"], {}),
        ([], {"SAFO_NONINTERACTIVE": "1"}),
        ([], {"CI": "true"}),
        ([], {"SAFO_UNATTENDED": "yes"}),
    ],
)
def test_safo_approve_unattended_fails_fast_even_on_tty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, extra_argv: list[str], extra_env: dict[str, str]
) -> None:
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    now = dt.datetime.now(dt.UTC).replace(microsecond=0)
    store = keyapproval.Store(tmp_path / ".local/state/safo/model-approvals", tmp_path / "s", tmp_path / "r")
    challenge = store.challenge("model-a", "brief", now)
    signed: list[bool] = []

    def fake_sign(*_args: object) -> str:
        signed.append(True)
        return "sig"

    monkeypatch.setattr(geminisign, "sign", fake_sign)

    err = io.StringIO()
    code = cli.main(
        ["approve", challenge.brief_digest[:16], *extra_argv],
        env={"HOME": str(tmp_path), "SAFO_APPROVAL_KEY": "/key", "SAFO_TOKEN": TOKEN, **extra_env},
        out=Terminal(),
        err=err,
        stdin=Terminal("y\nreason\n"),
        now=now,
    )
    assert code != 0
    assert not signed
    assert "ASK_GATE_HANDOFF:" in err.getvalue()
    assert f"OWNER_APPROVAL_REQUIRED: safo approve {challenge.brief_digest[:16]}" in err.getvalue()
    assert TOKEN not in err.getvalue()


def test_safo_approve_interactive_timeout_denies_without_signing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    now = dt.datetime.now(dt.UTC).replace(microsecond=0)
    store = keyapproval.Store(tmp_path / ".local/state/safo/model-approvals", tmp_path / "s", tmp_path / "r")
    challenge = store.challenge("model-a", "brief", now)
    key = tmp_path / "key"
    key.touch(mode=0o600)
    (tmp_path / "key.pub").touch()
    signed: list[bool] = []

    def fake_sign(*_args: object) -> str:
        signed.append(True)
        return "sig"

    monkeypatch.setattr(geminisign, "sign", fake_sign)

    rfd, wfd = os.pipe()
    try:
        err = io.StringIO()
        code = cli.main(
            ["approve", challenge.brief_digest[:16]],
            env={
                "HOME": str(tmp_path),
                "SAFO_APPROVAL_KEY": str(key),
                "SAFO_PROMPT_TIMEOUT": "0.08",
            },
            out=Terminal(),
            err=err,
            stdin=PipeTerminal(rfd),
            now=now,
        )
        assert code != 0
        assert not signed
        assert "ASK_GATE_TIMEOUT" in err.getvalue()
    finally:
        os.close(rfd)
        os.close(wfd)


def test_safo_approve_setup_unattended_fails_fast(tmp_path: Path) -> None:
    out = Terminal()
    ctx = LocalContext(
        out,
        {"HOME": str(tmp_path), "SAFO_NONINTERACTIVE": "1"},
        dt.datetime.now(dt.UTC),
        stdin=Terminal("key\n"),
    )
    with pytest.raises(askgate.AskGateHandoffError) as exc_info:
        approve._setup(ctx, argparse.Namespace(non_interactive=False))
    assert "OWNER_APPROVAL_REQUIRED: safo approve setup" in str(exc_info.value)


def test_safo_exempt_unattended_fails_fast_even_on_tty(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    ctx = LocalContext(
        Terminal(),
        {"HOME": str(tmp_path), "SAFO_NONINTERACTIVE": "1"},
        dt.datetime.now(dt.UTC),
        stdin=Terminal("y\n"),
    )
    with pytest.raises(askgate.AskGateHandoffError) as exc_info:
        exempt._terminal(ctx)
    assert "ASK_GATE_HANDOFF:" in str(exc_info.value)


def test_askpass_unattended_refuses_without_running_dialog() -> None:
    called: list[bool] = []

    def runner(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        called.append(True)
        return subprocess.CompletedProcess(args, 0, "secret\n", "")

    out, err = io.StringIO(), io.StringIO()
    code = askpass.main(
        ["askpass", "Enter PIN:"],
        {"SAFO_NONINTERACTIVE": "1", "SAFO_ASKPASS_CONTEXT": "approval"},
        "linux",
        lambda n: n if n == "zenity" else None,
        runner,
        out,
        err,
    )
    assert code == 1
    assert out.getvalue() == ""
    assert "ASK_GATE_HANDOFF:" in err.getvalue()
    assert "OWNER_APPROVAL_REQUIRED:" in err.getvalue()
    assert not called


def test_broker_client_unattended_marks_session_noninteractive(tmp_path: Path) -> None:
    cfg = broker_client.ClientConfig(
        socket=str(tmp_path / "broker.sock"),
        signing_key=str(tmp_path / "key"),
    )
    deps_unattended = broker_client.default_deps(
        cfg, {"SAFO_NONINTERACTIVE": "1"}, Terminal("yes\n"), Terminal(), tmp_path
    )
    assert deps_unattended.interactive is False
    deps_interactive = broker_client.default_deps(cfg, {}, Terminal("yes\n"), Terminal(), tmp_path)
    assert deps_interactive.interactive is True

    # Broker run_dryrun emits structured ASK_GATE_HANDOFF when non-interactive.
    err_dry = io.StringIO()
    cfg_dry = broker_client.ClientConfig(
        socket=str(tmp_path / "broker.sock"),
        signing_key=str(tmp_path / "key"),
        principal="owner",
    )
    rc_dry = broker_client.run_dryrun(cfg_dry, deps_unattended, io.StringIO(), err_dry)
    assert rc_dry != 0
    assert "ASK_GATE_HANDOFF:" in err_dry.getvalue()
    assert "OWNER_APPROVAL_REQUIRED: safo gemini paid-dryrun" in err_dry.getvalue()


def test_approve_lockout_and_repo_approve_unattended_emit_structured_handoff(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PR #1353 Copilot fixes: approve --i-understand-lockout and repo approve emit ASK_GATE_HANDOFF when unattended."""
    from safo.modes import repo as repo_mode

    err_repo = io.StringIO()
    rc_repo = cli.main(
        ["repo", "approve", "own/repo", "--data-class", "public", "--stage", "development"],
        env={"HOME": str(tmp_path), "SAFO_NONINTERACTIVE": "1"},
        out=Terminal(),
        err=err_repo,
        stdin=Terminal("y\n"),
    )
    assert rc_repo != 0
    assert "ASK_GATE_HANDOFF:" in err_repo.getvalue()
    assert "OWNER_APPROVAL_REQUIRED: safo repo approve own/repo" in err_repo.getvalue()

    # Adversarial shell-injection repo slug must be rejected BEFORE building HandoffNotice.
    err_inj = io.StringIO()
    rc_inj = cli.main(
        ["repo", "approve", "own/repo$(id)", "--data-class", "public", "--stage", "development"],
        env={"HOME": str(tmp_path), "SAFO_NONINTERACTIVE": "1"},
        out=Terminal(),
        err=err_inj,
        stdin=Terminal("y\n"),
    )
    assert rc_inj != 0
    assert "invalid repository slug" in err_inj.getvalue()
    assert "ASK_GATE_HANDOFF:" not in err_inj.getvalue()
    assert "OWNER_APPROVAL_REQUIRED:" not in err_inj.getvalue()

    # Verify _run_approve does not misclassify an agent session as a plain unattended handoff.
    err_agent = io.StringIO()
    ctx_agent = LocalContext(
        Terminal(),
        {"HOME": str(tmp_path), "CLAUDECODE": "1", "SAFO_NONINTERACTIVE": "1"},
        dt.datetime.now(dt.UTC),
        stdin=Terminal("y\n"),
    )
    with pytest.raises(Exception, match="outside an agent session"):
        repo_mode._run_approve(
            ctx_agent,
            argparse.Namespace(
                repo="own/repo",
                data_class="public",
                stage="development",
                config_dir="",
                agents="",
                agents_local="",
                repo_board="",
                backup_dir="",
                approval_ttl=300,
                approval_state_dir="",
                gate="CI green",
                gate_app_id=None,
                area=None,
                allow_reclassify=False,
                gui=False,
                no_gui=False,
                key=None,
                json=False,
            ),
        )
    assert err_agent.getvalue() == ""
