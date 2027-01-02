# SPDX-License-Identifier: Apache-2.0
"""Tests for hardware key auto-detect ordering, last-used hint, quick-pick, and passphrase default."""

from __future__ import annotations

import base64
import datetime as dt
import io
import os
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Any

import pytest

from safo import cli, geminisign, hooks, key_select, keyapproval
from safo.agentsfile import AgentsFile
from safo.context import LocalContext
from safo.errors import ConfigError
from safo.modes import approve


class Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


def _field(value: bytes) -> bytes:
    return len(value).to_bytes(4, "big") + value


def _candidate(tmp_path: Path, label: str, byte: int) -> key_select.Candidate:
    blob = _field(b"sk-ssh-ed25519@openssh.com") + _field(bytes([byte]) * 32) + _field(b"ssh:test")
    encoded = base64.b64encode(blob).decode()
    enrolled = geminisign.Enrolled(label, "sk-ssh-ed25519@openssh.com", blob, encoded, geminisign.fingerprint_of(blob))
    handle = str(tmp_path / ".ssh" / f"safo-model-approval-{label}")
    return (handle, label, enrolled)


def _ctx(
    tmp_path: Path,
    *,
    stdin: io.StringIO | None = None,
    out: io.StringIO | None = None,
    env: dict[str, str] | None = None,
) -> LocalContext:
    merged_env = {"HOME": str(tmp_path), "XDG_STATE_HOME": str(tmp_path / "state")}
    if env:
        merged_env.update(env)
    return LocalContext(
        now=dt.datetime.now(dt.UTC).replace(microsecond=0),
        env=merged_env,
        out=out if out is not None else Terminal(),
        err=io.StringIO(),
        stdin=stdin if stdin is not None else Terminal(),
        dry_run=False,
    )


# ---------------------------------------------------------------------------
# 1. Bounded ykman attached-key probe & ordering
# ---------------------------------------------------------------------------


def test_attached_serials_extracts_only_last_three_digits(monkeypatch: pytest.MonkeyPatch) -> None:
    seen_cmd: list[tuple[list[str], float]] = []

    def fake_read(cmd: list[str], *, timeout: float) -> str | None:
        seen_cmd.append((cmd, timeout))
        return "12345678\n99887456\nnot-a-serial\n"

    monkeypatch.setattr(shutil, "which", lambda name, path=None: "/usr/bin/ykman")
    monkeypatch.setattr(key_select, "_read_bounded_stdout", fake_read)

    suffixes = key_select.attached_serials({"PATH": "/usr/bin"})
    assert suffixes == frozenset({"678", "456"})
    assert all(len(item) == 3 for item in suffixes)
    assert "12345678" not in suffixes and "99887456" not in suffixes
    assert seen_cmd == [(["/usr/bin/ykman", "list", "--serials"], key_select.YKMAN_TIMEOUT_SECONDS)]


def test_attached_serials_missing_or_empty_path_ignores_ambient_env(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_which(*args: Any, **kwargs: Any) -> str | None:
        pytest.fail("shutil.which must not be called when ctx.env has no PATH")

    monkeypatch.setattr(shutil, "which", fail_which)
    assert key_select.attached_serials({}) == frozenset()
    assert key_select.attached_serials({"PATH": ""}) == frozenset()


def test_attached_serials_handles_missing_timeout_oversize_and_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(shutil, "which", lambda name, path=None: None)
    assert key_select.attached_serials({"PATH": "/usr/bin"}) == frozenset()

    # Real bounded pipe read: oversized output is aborted and reaped without reading unbounded memory.
    noisy_ykman = tmp_path / "ykman-noisy"
    noisy_ykman.write_text("#!/bin/sh\nhead -c 65536 /dev/zero | tr '\\0' '1'\n")
    noisy_ykman.chmod(0o700)
    monkeypatch.setattr(shutil, "which", lambda name, path=None: str(noisy_ykman))
    assert key_select.attached_serials({"PATH": str(tmp_path)}, timeout=1.0) == frozenset()

    # Real bounded pipe read: slow process is killed on timeout.
    slow_ykman = tmp_path / "ykman-slow"
    slow_ykman.write_text("#!/bin/sh\nsleep 5\n")
    slow_ykman.chmod(0o700)
    monkeypatch.setattr(shutil, "which", lambda name, path=None: str(slow_ykman))
    assert key_select.attached_serials({"PATH": str(tmp_path)}, timeout=0.1) == frozenset()

    # Real bounded pipe read: non-zero exit returns empty set.
    fail_ykman = tmp_path / "ykman-fail"
    fail_ykman.write_text("#!/bin/sh\necho 12345678\nexit 1\n")
    fail_ykman.chmod(0o700)
    monkeypatch.setattr(shutil, "which", lambda name, path=None: str(fail_ykman))
    assert key_select.attached_serials({"PATH": str(tmp_path)}, timeout=1.0) == frozenset()


def test_label_matches_suffix_tokens() -> None:
    assert key_select.label_matches_suffix("yubikey-5c-123", {"123"})
    assert key_select.label_matches_suffix("yk-456-backup", {"456"})
    assert not key_select.label_matches_suffix("yk-1234-backup", {"123", "234"})
    assert not key_select.label_matches_suffix("123-key", {"123"})
    assert not key_select.label_matches_suffix("pico-fido", {"123"})


def test_order_candidates_prioritizes_attached_then_last_used(tmp_path: Path) -> None:
    c1 = _candidate(tmp_path, "yk-111-main", 1)
    c2 = _candidate(tmp_path, "yk-222-spare", 2)
    c3 = _candidate(tmp_path, "pico-333", 3)

    ordered = key_select.order_candidates([c1, c2, c3], attached_suffixes={"222"}, last_label="pico-333")
    assert [c[1] for c in ordered] == ["yk-222-spare", "pico-333", "yk-111-main"]

    # Both attached: last_used wins tie within attached group.
    ordered_both = key_select.order_candidates(
        [c1, c2, c3], attached_suffixes={"111", "222"}, last_label="yk-222-spare"
    )
    assert [c[1] for c in ordered_both] == ["yk-222-spare", "yk-111-main", "pico-333"]


# ---------------------------------------------------------------------------
# 2. Non-authoritative last-used key hint confinement & symlink refusal
# ---------------------------------------------------------------------------


def test_last_key_label_roundtrip_and_permissions(tmp_path: Path) -> None:
    env = {"XDG_STATE_HOME": str(tmp_path / "state")}
    assert key_select.read_last_key_label(tmp_path, env) is None
    assert key_select.write_last_key_label(tmp_path, "yubikey-5c-123", env) is True

    hint_path = tmp_path / "state" / "safo" / "last-approval-key"
    assert stat.S_IMODE(hint_path.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(hint_path.stat().st_mode) == 0o600
    assert key_select.read_last_key_label(tmp_path, env) == "yubikey-5c-123"


def test_last_key_label_refuses_symlinks_fifo_oversize_and_invalid_labels(tmp_path: Path) -> None:
    state_dir = tmp_path / "state" / "safo"
    state_dir.mkdir(parents=True, mode=0o700)
    env = {"XDG_STATE_HOME": str(tmp_path / "state")}
    hint_path = state_dir / "last-approval-key"

    # Symlink file refused on both read and write
    target = tmp_path / "outside.txt"
    target.write_text("yubikey-5c-123\n")
    hint_path.symlink_to(target)
    assert key_select.read_last_key_label(tmp_path, env) is None
    assert key_select.write_last_key_label(tmp_path, "yk-222", env) is False
    assert target.read_text() == "yubikey-5c-123\n"
    hint_path.unlink()

    # FIFO refused without blocking
    os.mkfifo(hint_path)
    assert key_select.read_last_key_label(tmp_path, env) is None
    assert key_select.write_last_key_label(tmp_path, "yk-222", env) is False
    hint_path.unlink()

    # Oversized file (>256 bytes) refused
    hint_path.write_text("a" * 300 + "\n")
    assert key_select.read_last_key_label(tmp_path, env) is None
    hint_path.unlink()

    # Symlinked parent directory refused
    real_dir = tmp_path / "real-safo"
    real_dir.mkdir(mode=0o700)
    link_state = tmp_path / "link-state"
    link_state.mkdir(mode=0o700)
    (link_state / "safo").symlink_to(real_dir)
    link_env = {"XDG_STATE_HOME": str(link_state)}
    assert key_select.write_last_key_label(tmp_path, "yk-222", link_env) is False
    assert key_select.read_last_key_label(tmp_path, link_env) is None

    # Symlinked XDG_STATE_HOME ancestor itself refused on both write and read
    real_base = tmp_path / "real-state-base"
    real_base.mkdir(mode=0o700)
    symlink_base = tmp_path / "symlink-state-base"
    symlink_base.symlink_to(real_base)
    symlink_base_env = {"XDG_STATE_HOME": str(symlink_base)}
    assert key_select.write_last_key_label(tmp_path, "yk-222", symlink_base_env) is False
    assert not (real_base / "safo").exists()
    (real_base / "safo").mkdir(mode=0o700)
    (real_base / "safo" / "last-approval-key").write_text("yk-222\n")
    assert key_select.read_last_key_label(tmp_path, symlink_base_env) is None

    # Invalid label (path / spaces / control chars) refused on write and read
    assert key_select.write_last_key_label(tmp_path, "../evil", env) is False
    assert key_select.write_last_key_label(tmp_path, "bad label", env) is False
    hint_path.write_text("../evil\n")
    assert key_select.read_last_key_label(tmp_path, env) is None


# ---------------------------------------------------------------------------
# 3. 1-keystroke interactive quick-pick
# ---------------------------------------------------------------------------


def test_choose_candidate_order_single_attached_match_skips_menu(tmp_path: Path) -> None:
    c1 = _candidate(tmp_path, "yk-111", 1)
    c2 = _candidate(tmp_path, "yk-222", 2)
    out = Terminal()
    ctx = _ctx(tmp_path, stdin=Terminal(""), out=out)

    result = key_select.choose_candidate_order(ctx, [c1, c2], attached_suffixes={"222"}, last_label="yk-111")
    assert [c[1] for c in result] == ["yk-222", "yk-111"]
    assert "Select signing key" not in out.getvalue()


def test_choose_candidate_order_quick_pick_and_default_enter(tmp_path: Path) -> None:
    c1 = _candidate(tmp_path, "yk-111", 1)
    c2 = _candidate(tmp_path, "pico-fido", 2)
    c3 = _candidate(tmp_path, "yk-333", 3)

    # Enter selects default (last-used label moved to [1])
    out_enter = Terminal()
    ctx_enter = _ctx(tmp_path, stdin=Terminal("\n"), out=out_enter)
    res_enter = key_select.choose_candidate_order(
        ctx_enter, [c1, c2, c3], attached_suffixes=frozenset(), last_label="pico-fido"
    )
    assert [c[1] for c in res_enter] == ["pico-fido", "yk-111", "yk-333"]
    assert "[1] pico-fido (last used)" in out_enter.getvalue()
    assert "[2] yk-111" in out_enter.getvalue()

    # Typing "3" moves option 3 to index 0, preserving remaining candidates as fallback
    out_pick = Terminal()
    ctx_pick = _ctx(tmp_path, stdin=Terminal("3\n"), out=out_pick)
    res_pick = key_select.choose_candidate_order(
        ctx_pick, [c1, c2, c3], attached_suffixes=frozenset(), last_label="pico-fido"
    )
    assert [c[1] for c in res_pick] == ["yk-333", "pico-fido", "yk-111"]

    # When 2+ attached keys are ambiguous and last-used is a different enrolled key,
    # last-used is placed at [1] so pressing Enter selects it as documented.
    out_ambig = Terminal()
    ctx_ambig = _ctx(tmp_path, stdin=Terminal("\n"), out=out_ambig)
    res_ambig = key_select.choose_candidate_order(
        ctx_ambig, [c1, c2, c3], attached_suffixes={"111", "333"}, last_label="pico-fido"
    )
    assert [c[1] for c in res_ambig] == ["pico-fido", "yk-111", "yk-333"]
    assert "[1] pico-fido (last used)" in out_ambig.getvalue()

    # Invalid choice (including non-ASCII superscript digit) raises ConfigError
    for bad_input in ("9\n", "²\n"):
        ctx_bad = _ctx(tmp_path, stdin=Terminal(bad_input), out=Terminal())
        with pytest.raises(ConfigError, match="invalid key selection"):
            key_select.choose_candidate_order(ctx_bad, [c1, c2], attached_suffixes=frozenset(), last_label=None)


def test_choose_candidate_order_never_prompts_when_non_interactive(tmp_path: Path) -> None:
    c1 = _candidate(tmp_path, "yk-111", 1)
    c2 = _candidate(tmp_path, "yk-222", 2)
    out = io.StringIO()  # not a TTY
    ctx = _ctx(tmp_path, stdin=io.StringIO(), out=out)

    result = key_select.choose_candidate_order(ctx, [c1, c2], attached_suffixes=frozenset(), last_label="yk-222")
    assert [c[1] for c in result] == ["yk-222", "yk-111"]
    assert out.getvalue() == ""


# ---------------------------------------------------------------------------
# 4. approve keys add: -N "" default vs --passphrase opt-in
# ---------------------------------------------------------------------------


def _setup_keys_add_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tmp_path.chmod(0o700)
    signers = tmp_path / "safe-signers"
    revoked = tmp_path / "safe-revoked"
    signers.write_text("")
    revoked.write_text("")
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", signers)
    monkeypatch.setattr(hooks, "MODEL_REVOKED", revoked)
    monkeypatch.setattr(approve, "TRUST_OWNER_UID", os.getuid())
    monkeypatch.setattr(approve, "TRUST_WALK_ROOT", tmp_path)
    monkeypatch.setattr(approve, "_sudo_preflight", lambda *args: None)
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(geminisign, "load_roster", lambda *a, **kw: geminisign.Roster((), frozenset(), True))


def test_keys_add_defaults_to_empty_passphrase_and_opt_in_flag(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _setup_keys_add_env(tmp_path, monkeypatch)
    captured: list[list[str]] = []

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured.append(argv)
        return subprocess.CompletedProcess(argv, 1)

    monkeypatch.setattr(subprocess, "run", fake_run)

    # Default omits interactive passphrase prompt by passing -N ""
    handle_default = tmp_path / "handle-default"
    code = cli.main(
        ["approve", "keys", "add", "--key", str(handle_default)],
        env={"HOME": str(tmp_path)},
        stdin=Terminal(),
        out=Terminal(),
        err=io.StringIO(),
    )
    assert code != 0
    assert captured[-1] == [
        "ssh-keygen",
        "-t",
        "ed25519-sk",
        "-O",
        "verify-required",
        "-N",
        "",
        "-C",
        "",
        "-f",
        str(handle_default),
    ]

    # Opt-in --passphrase omits -N "" so ssh-keygen prompts for a handle passphrase
    handle_pass = tmp_path / "handle-pass"
    code_pass = cli.main(
        ["approve", "keys", "add", "--passphrase", "--key", str(handle_pass)],
        env={"HOME": str(tmp_path)},
        stdin=Terminal(),
        out=Terminal(),
        err=io.StringIO(),
    )
    assert code_pass != 0
    assert captured[-1] == [
        "ssh-keygen",
        "-t",
        "ed25519-sk",
        "-O",
        "verify-required",
        "-C",
        "",
        "-f",
        str(handle_pass),
    ]


def test_passphrase_flag_rejected_outside_keys_add(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _setup_keys_add_env(tmp_path, monkeypatch)
    for subcmd in ("list", "setup"):
        err = io.StringIO()
        code = cli.main(
            ["approve", "keys", subcmd, "--passphrase"],
            env={"HOME": str(tmp_path)},
            out=Terminal(),
            err=err,
        )
        assert code != 0 and "passphrase is only for keys add" in err.getvalue()


# ---------------------------------------------------------------------------
# 5. End-to-end _sign_first integration + revert proof
# ---------------------------------------------------------------------------


def _run_approve_two_keys(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    attached: frozenset[str],
    stdin_text: str,
) -> tuple[int, list[str], str | None]:
    tmp_path.chmod(0o700)
    ssh = tmp_path / ".ssh"
    ssh.mkdir(mode=0o700, exist_ok=True)
    now = dt.datetime.now(dt.UTC).replace(microsecond=0)
    prints: dict[str, str] = {}
    lines: list[str] = []
    for n, label in ((1, "yk-111"), (2, "yk-222")):
        blob = _field(b"sk-ssh-ed25519@openssh.com") + _field(bytes([n]) * 32) + _field(b"ssh:test")
        enc = base64.b64encode(blob).decode()
        prints[label] = geminisign.fingerprint_of(blob)
        lines.append(
            f'# safo: {label} require-pin\n{label} namespaces="{geminisign.MODEL_APPROVAL_NAMESPACE}" '
            f"sk-ssh-ed25519@openssh.com {enc} user@host\n"
        )
        handle = ssh / f"safo-model-approval-{label}"
        handle.write_text("handle")
        handle.chmod(0o600)
        Path(str(handle) + ".pub").write_text(f"sk-ssh-ed25519@openssh.com {enc} user@host\n")

    signers = tmp_path / "signers"
    revoked = tmp_path / "revoked"
    signers.write_text("".join(lines))
    revoked.write_text("")
    monkeypatch.setattr(hooks, "MODEL_SIGNERS", signers)
    monkeypatch.setattr(hooks, "MODEL_REVOKED", revoked)
    monkeypatch.setattr(approve, "TRUST_OWNER_UID", os.getuid())
    monkeypatch.setattr(approve, "TRUST_WALK_ROOT", tmp_path)
    monkeypatch.setattr(geminisign, "read_trust_file", lambda path, uid, what: path.read_bytes())
    monkeypatch.setattr(approve, "load_agents_for", lambda *args: AgentsFile((), (), (), ()))
    monkeypatch.setattr(approve, "_terminal_available", lambda: True)
    monkeypatch.setattr(approve, "_clock", lambda: now)
    monkeypatch.setattr(key_select, "attached_serials", lambda env=None, **kw: attached)

    state_root = tmp_path / "state"
    store = keyapproval.Store(state_root / "safo" / "model-approvals", signers, revoked)
    challenge = store.challenge("model-a", "brief", now)
    monkeypatch.setattr(keyapproval.Store, "put", lambda self, payload, sig: "id1")

    tried_labels: list[str] = []

    def fake_sign(key: str, payload: bytes, *args: object) -> str:
        label = Path(key).name.removeprefix("safo-model-approval-")
        tried_labels.append(label)
        return "sig:" + label

    def fake_verify(trust: object, payload: bytes, armor: str, **kwargs: object) -> geminisign.Verified:
        label = armor.split(":", 1)[1]
        return geminisign.Verified(label, prints[label], "sk", True, True, True)

    monkeypatch.setattr(geminisign, "sign", fake_sign)
    monkeypatch.setattr(geminisign, "verify", fake_verify)

    env = {"HOME": str(tmp_path), "XDG_STATE_HOME": str(state_root)}
    code = cli.main(
        ["approve", challenge.id],
        env=env,
        stdin=Terminal(stdin_text),
        out=Terminal(),
        err=io.StringIO(),
        now=now,
    )
    recorded = key_select.read_last_key_label(tmp_path, env)
    return code, tried_labels, recorded


def test_approve_autodetects_attached_key_and_records_last_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, tried, recorded = _run_approve_two_keys(
        tmp_path, monkeypatch, attached=frozenset({"222"}), stdin_text="y\nship it\n"
    )
    assert code == 0
    assert tried == ["yk-222"]
    assert recorded == "yk-222"


def test_revert_proof_disabling_key_select_breaks_autodetect(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Revert proof: bypassing choose_candidate_order falls back to roster order (yk-111 instead of yk-222)."""
    monkeypatch.setattr(
        key_select,
        "choose_candidate_order",
        lambda ctx, candidates, **kwargs: list(candidates),
    )
    code, tried, _ = _run_approve_two_keys(
        tmp_path, monkeypatch, attached=frozenset({"222"}), stdin_text="y\nship it\n"
    )
    assert code == 0
    assert tried == ["yk-111"]
