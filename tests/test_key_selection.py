# SPDX-License-Identifier: Apache-2.0
"""Lease key choices use the enrolled label and blob, never a filename guess."""

import io
import os
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from geminidata import fake_sk_armor, fake_sk_key
from safo import gemini, geminisign, hooks, key_ux
from safo.approvalbroker import lease_signer
from safo.context import LocalContext
from safo.errors import ConfigError
from safo.key_enroll_ux import signing_candidates
from safo.modes import approve


class Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


@pytest.fixture
def ctx(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> LocalContext:
    # User namespaces display system ancestors as nobody. Only model ownership above the fixture.
    lstat = Path.lstat

    def fixture_stat(path: Path) -> os.stat_result:
        info = lstat(path)
        if path in tmp_path.parents and info.st_uid == 65534:
            fields = list(info)
            fields[4] = 0
            return os.stat_result(fields)
        return info

    monkeypatch.setattr(Path, "lstat", fixture_stat)
    ssh = tmp_path / ".ssh"
    ssh.mkdir(mode=0o700)
    roster = tmp_path / "roster"
    revoked = tmp_path / "revoked"
    revoked.write_text("")
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", roster)
    monkeypatch.setattr(hooks, "MODEL_REVOKED", revoked)
    monkeypatch.setattr(approve, "trust_path_problem", lambda *args: None)
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
    lines = []
    for index, label in enumerate(("desk", "spare"), 1):
        _, public = fake_sk_key(index)
        body = f"sk-ssh-ed25519@openssh.com {public}"
        lines.append(f"# safo: {label} require-pin\n")
        lines.append(f'{label} namespaces="{geminisign.MODEL_APPROVAL_NAMESPACE}" {body}\n')
        (ssh / f"safo-model-approval-key{index}.pub").write_text(body + "\n")
    roster.write_text("".join(lines))
    return LocalContext(io.StringIO(), {"HOME": str(tmp_path)}, approve._clock(), stdin=Terminal())


def labels(ctx: LocalContext, key: str | None = None) -> list[str]:
    return [item[1] for item in signing_candidates(ctx, lease_signer._trust(), time.monotonic() + 60, key)]


@pytest.mark.parametrize(("answer", "expected"), [("\n", "desk"), ("2\n", "spare")])
def test_picker(ctx: LocalContext, answer: str, expected: str) -> None:
    ctx.stdin = Terminal(answer)
    assert labels(ctx) == [expected]
    ctx.out.seek(0)
    summary = ctx.out.read()
    assert "1 hardware key signature required (2 enrolled)" in summary
    assert "1. desk (safo-model-approval-key1.pub)" in summary
    assert "2. spare (safo-model-approval-key2.pub)" in summary


@pytest.mark.parametrize("answer", ["", "1", "3\n", "x\n", "0\n", " " * 30 + "\n"])
def test_bad_choice_never_signs(ctx: LocalContext, answer: str) -> None:
    ctx.stdin = Terminal(answer)
    with pytest.raises(ConfigError):
        labels(ctx)


def test_explicit_precedence(ctx: LocalContext) -> None:
    handle = ctx.home / ".ssh/safo-model-approval-key2.pub"
    ctx.env = {**ctx.env, "SAFO_APPROVAL_KEY": str(handle)}
    assert labels(ctx) == ["spare"]
    assert labels(ctx, "desk") == ["desk"]
    assert labels(ctx, str(handle)) == ["spare"]
    assert labels(ctx, "~/.ssh/safo-model-approval-key2.pub") == ["spare"]
    handle.with_suffix("").write_text("handle")
    assert labels(ctx, str(handle.with_suffix(""))) == ["spare"]
    for bad in ("", "unknown", "../key", "~/.ssh/../.ssh/safo-model-approval-key2.pub"):
        with pytest.raises(ConfigError):
            labels(ctx, bad)


def test_untrusted_handles(ctx: LocalContext) -> None:
    handle = ctx.home / ".ssh/safo-model-approval-key2.pub"
    outside = ctx.home / "key.pub"
    outside.write_bytes(handle.read_bytes())
    linked = handle.parent / "symlink.pub"
    linked.symlink_to(handle)
    private = handle.with_suffix("")
    private.symlink_to(outside)
    for invalid in (outside, linked, private):
        with pytest.raises(ConfigError):
            labels(ctx, str(invalid))
    with pytest.raises(ConfigError):
        labels(ctx, "spare")
    private.unlink()
    handle.chmod(0o666)
    with pytest.raises(ConfigError):
        labels(ctx, str(handle))
    assert labels(ctx) == ["desk"]


def test_revoked_and_unenrolled(ctx: LocalContext) -> None:
    hooks.MODEL_REVOKED.write_text(geminisign.fingerprint_of(fake_sk_key(2)[0]) + "\n")
    assert labels(ctx) == ["desk"]
    with pytest.raises(ConfigError):
        labels(ctx, "spare")
    handle = ctx.home / ".ssh/safo-model-approval-key1.pub"
    handle.write_text("sk-ssh-ed25519@openssh.com " + fake_sk_key(3)[1])
    with pytest.raises(ConfigError):
        labels(ctx, str(handle))


def test_non_tty_full_timeout_per_attempt(ctx: LocalContext, monkeypatch: pytest.MonkeyPatch) -> None:
    ctx.stdin = io.StringIO()
    monkeypatch.delenv("SAFO_GUARD_TIMEOUT", raising=False)
    assert key_ux._timeout() == 60
    calls: list[tuple[str, float]] = []
    now = time.monotonic()
    monkeypatch.setattr(time, "monotonic", lambda: now)
    blob = fake_sk_key(2)[0]

    def attempt(handle: str, *args: object, timeout: float) -> str:
        nonlocal now
        assert isinstance(ctx.out, io.StringIO)
        calls.append((Path(handle).name, timeout))
        label = "desk" if len(calls) == 1 else "spare"
        assert ctx.out.getvalue().endswith(f"Signing with key: {label} ({handle})\n")
        if len(calls) == 1:
            now += 61
            raise gemini.RefusedError("timed out")
        return fake_sk_armor(blob, 5, namespace=geminisign.LEASE_NAMESPACE)

    monkeypatch.setattr(geminisign, "sign", attempt)
    signer = lease_signer.HardwareSigner(ctx=ctx)
    monkeypatch.setattr(signer, "verify", lambda payload, meta: True)
    assert signer.sign(b"lease")["key_fingerprint"] == geminisign.fingerprint_of(blob)
    assert calls == [("safo-model-approval-key1.pub", 60), ("safo-model-approval-key2.pub", 60)]


def test_custom_configured_label_stays_in_ssh(ctx: LocalContext) -> None:
    source = ctx.home / ".ssh/safo-model-approval-key2.pub"
    for handle in (ctx.home / ".ssh/custom.pub", ctx.home / "custom.pub"):
        source.rename(handle)
        source = handle
        ctx.env = {**ctx.env, "SAFO_APPROVAL_KEY": str(handle)}
        assert labels(ctx) == ["spare"]
        if handle.parent == ctx.home:
            with pytest.raises(ConfigError):
                labels(ctx, "spare")
        else:
            assert labels(ctx, "spare") == ["spare"]


@pytest.mark.parametrize("source", ["env", "hooks"])
def test_configured_handle_skips_discovery(ctx: LocalContext, monkeypatch: pytest.MonkeyPatch, source: str) -> None:
    handle = ctx.home / ".ssh/safo-model-approval-key2.pub"
    if source == "env":
        ctx.env = {**ctx.env, "SAFO_APPROVAL_KEY": str(handle)}
    else:
        monkeypatch.setattr(approve, "agents_path", lambda *args: ctx.home / "roster")
        config = SimpleNamespace(hooks=SimpleNamespace(approval_key_file=str(handle)))
        monkeypatch.setattr(approve, "load_agents_for", lambda *args: config)
    monkeypatch.setattr(approve, "_scan_candidates", lambda *a, **kw: pytest.fail("unexpected scan"))
    assert labels(ctx) == ["spare"]
    handle.unlink()
    with pytest.raises(ConfigError):
        labels(ctx)


@pytest.mark.parametrize("mode", ["interactive", "noninteractive", "label"])
def test_retry_same_key_handles(ctx: LocalContext, monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    public = ctx.home / ".ssh/safo-model-approval-key1.pub"
    private = public.with_name("safo-model-approval-key1z")
    private.write_text("fixture")
    private.with_suffix(".pub").write_bytes(public.read_bytes())
    ctx.stdin = io.StringIO() if mode == "noninteractive" else Terminal("1\n")
    calls: list[str] = []
    blob = fake_sk_key(1)[0]

    def attempt(handle: str, *args: object, timeout: float) -> str:
        calls.append(handle)
        if len(calls) == 1:
            raise gemini.RefusedError("agent unavailable")
        return fake_sk_armor(blob, 5, namespace=geminisign.LEASE_NAMESPACE)

    monkeypatch.setattr(geminisign, "sign", attempt)
    signer = lease_signer.HardwareSigner(key="desk" if mode == "label" else None, ctx=ctx)
    monkeypatch.setattr(signer, "verify", lambda payload, meta: True)
    assert signer.sign(b"lease")["key_fingerprint"] == geminisign.fingerprint_of(blob)
    assert calls == ([str(private), str(public)] if mode == "label" else [str(public), str(private)])
    ctx.out.seek(0)
    summary = ctx.out.read()
    if mode == "interactive":
        assert summary.count(". desk (") == 1 and "2. spare (" in summary
    else:
        assert "Choose a key" not in summary


def test_label_combines_discovered_pub_and_configured_custom_private(
    ctx: LocalContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    public = ctx.home / ".ssh/safo-model-approval-key1.pub"
    custom = ctx.home / ".ssh/custom-desk"
    custom.write_text("fixture")
    custom.with_suffix(".pub").write_bytes(public.read_bytes())
    ctx.env = {**ctx.env, "SAFO_APPROVAL_KEY": str(custom)}
    candidates = signing_candidates(ctx, lease_signer._trust(), time.monotonic() + 60, "desk")
    assert [item[0] for item in candidates] == [str(custom), str(public)]
    ctx.env = {**ctx.env, "SAFO_APPROVAL_KEY": str(public)}
    deduped = signing_candidates(ctx, lease_signer._trust(), time.monotonic() + 60, "desk")
    assert [item[0] for item in deduped] == [str(public)]
    ctx.env = {**ctx.env, "SAFO_APPROVAL_KEY": str(custom)}
    calls: list[str] = []
    blob = fake_sk_key(1)[0]

    def attempt(handle: str, *args: object, timeout: float) -> str:
        calls.append(handle)
        if handle == str(public):
            raise gemini.RefusedError("agent unavailable")
        return fake_sk_armor(blob, 5, namespace=geminisign.LEASE_NAMESPACE)

    monkeypatch.setattr(geminisign, "sign", attempt)
    signer = lease_signer.HardwareSigner(key="desk", ctx=ctx)
    monkeypatch.setattr(signer, "verify", lambda payload, meta: True)
    assert signer.sign(b"lease")["key_fingerprint"] == geminisign.fingerprint_of(blob)
    assert calls == [str(custom)]
