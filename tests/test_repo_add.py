# SPDX-License-Identifier: Apache-2.0
"""Unit and adversarial tests for atomic, owner-authorized `safo repo add` (#1343)."""

from __future__ import annotations

import datetime as dt
import io
import json
import os
import re
import socket
import stat
import threading
from pathlib import Path
from typing import Any

import pytest

from agentsdata import write_agents
from safo import agentsfile, cli, geminisign, repo_add, schema
from safo.approvalbroker import canonical, transport
from safo.errors import ConfigError
from safo.modes import hooks as hooks_mode
from safo.modes import load_all

ROOT = Path(__file__).parent.parent
BOARD_FIXTURE = ROOT / "tests" / "data" / "board.yaml"
FIXED_NOW = dt.datetime(2026, 12, 30, 15, 0, 0, tzinfo=dt.UTC)


def _setup_config_dir(tmp_path: Path) -> tuple[Path, Path, Path]:
    cfg = tmp_path / "cfg"
    cfg.mkdir(mode=0o700)
    cfg.chmod(0o700)
    agents_path = write_agents(cfg / "agents.yaml")
    board_path = cfg / "board.yaml"
    board_path.write_bytes(BOARD_FIXTURE.read_bytes())
    board_path.chmod(0o600)
    return cfg, agents_path, board_path


def _fake_trust(tmp_path: Path) -> geminisign.Trust:
    signers = tmp_path / "signers"
    revoked = tmp_path / "revoked"
    signers.write_text("", encoding="utf-8")
    revoked.write_text("", encoding="utf-8")
    return geminisign.Trust(signers=signers, revoked=revoked, uid=os.geteuid(), revocation_required=False)


def _mock_hardware_verify(
    monkeypatch: pytest.MonkeyPatch,
    *,
    hardware: bool = True,
    user_present: bool | None = True,
    user_verified: bool | None = True,
    expected_sig: str = "-----BEGIN SSH SIGNATURE-----\nFAKE-HW-SIG\n-----END SSH SIGNATURE-----\n",
) -> None:
    def _verify(
        trust_cfg: geminisign.Trust,
        payload: bytes,
        armor: str,
        *,
        namespace: str = geminisign.NAMESPACE,
        now: dt.datetime | None = None,
        deadline: float | None = None,
    ) -> geminisign.Verified:
        from safo.gemini import RefusedError

        assert namespace == geminisign.MODEL_APPROVAL_NAMESPACE
        if armor != expected_sig:
            raise RefusedError("signature does not verify")
        return geminisign.Verified(
            label="yubikey-primary",
            fingerprint="SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            key_type="sk-ssh-ed25519@openssh.com" if hardware else "ssh-ed25519",
            hardware=hardware,
            user_present=user_present,
            user_verified=user_verified,
        )

    monkeypatch.setattr(geminisign, "verify", _verify)


def _approval_for(plan: repo_add.RepoAddPlan) -> repo_add.VerifiedApproval:
    return repo_add.VerifiedApproval(
        method="hardware-key",
        nonce="a" * 48,
        signer="yubikey-primary",
        action_digest=plan.action.digest(),
    )


def _recover_approval_for(action: repo_add.RepoRecoverAction) -> repo_add.VerifiedApproval:
    return repo_add.VerifiedApproval(
        method="hardware-key",
        nonce="d" * 48,
        signer="yubikey-primary",
        action_digest=action.digest(),
    )


# -- Core happy path, validation, and idempotency -----------------------------


def test_atomic_repo_add_updates_both_files_with_0600_backups_and_validates(tmp_path: Path) -> None:
    _, agents_path, board_path = _setup_config_dir(tmp_path)

    result = repo_add.apply_repo_add(
        agents_path,
        board_path,
        repo="acme/new-service",
        data_class="public",
        stage="development",
        gate="CI green",
        gate_app_id=15368,
        area="Core",
        now=FIXED_NOW,
        authorize=_approval_for,
    )

    assert result.changed is True
    assert result.agents_backup is not None and result.agents_backup.is_file()
    assert result.board_backup is not None and result.board_backup.is_file()
    assert stat.S_IMODE(result.agents_backup.stat().st_mode) == 0o600
    assert stat.S_IMODE(result.board_backup.stat().st_mode) == 0o600
    assert stat.S_IMODE(result.agents_backup.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(agents_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(board_path.stat().st_mode) == 0o600
    assert "+  - acme/new-service" in result.diff or "+- acme/new-service" in result.diff
    assert "new-service" in result.diff

    loaded_agents = agentsfile.load_agents(agents_path)
    setting = loaded_agents.repo_setting("acme/new-service")
    assert setting.listed is True
    assert setting.data_class == "public"
    assert setting.stage == "development"
    assert setting.gate == "CI green"
    assert setting.gate_app_id == 15368
    assert "acme/new-service" in loaded_agents.hooks.tracking_repos

    loaded_board = schema.load_board(board_path, check_fields=True)
    added = next(r for r in loaded_board.repositories if r.full_name == "acme/new-service")
    assert added.default_area == "Core"


def test_idempotent_rerun_is_noop_and_preserves_existing_metadata(tmp_path: Path) -> None:
    cfg, agents_path, board_path = _setup_config_dir(tmp_path)

    first = repo_add.apply_repo_add(
        agents_path,
        board_path,
        repo="acme/widgets",
        data_class="internal",
        stage="production",
        gate="CI green",
        area="Core",
        now=FIXED_NOW,
        authorize=_approval_for,
    )
    assert first.changed is True
    # Preserves existing area_rules from tests/data/board.yaml on acme/widgets
    board_after_first = schema.load_board(board_path)
    widgets = next(r for r in board_after_first.repositories if r.full_name == "acme/widgets")
    assert len(widgets.area_rules) == 1
    assert widgets.area_rules[0].area == "Docs"

    backup_count_before = len(list((cfg / "backups").iterdir()))

    def _must_not_authorize(_plan: repo_add.RepoAddPlan) -> repo_add.VerifiedApproval:
        raise AssertionError("idempotent no-op must not request authorization")

    second = repo_add.apply_repo_add(
        agents_path,
        board_path,
        repo="ACME/WIDGETS",
        data_class="internal",
        stage="production",
        gate="CI green",
        area="Core",
        now=FIXED_NOW,
        authorize=_must_not_authorize,
    )
    assert second.changed is False
    assert second.agents_backup is None
    assert second.board_backup is None
    assert second.diff == ""
    assert len(list((cfg / "backups").iterdir())) == backup_count_before


# -- Silent data_class downgrade refusal & explicit reclassification ----------


@pytest.mark.parametrize(
    ("initial_class", "target_class"),
    [
        ("sensitive", "private"),
        ("sensitive", "internal"),
        ("sensitive", "public"),
        ("private", "internal"),
        ("private", "public"),
        ("internal", "public"),
    ],
)
def test_silent_data_class_downgrade_is_refused(tmp_path: Path, initial_class: str, target_class: str) -> None:
    _, agents_path, board_path = _setup_config_dir(tmp_path)
    repo_add.apply_repo_add(
        agents_path,
        board_path,
        repo="acme/vault",
        data_class=initial_class,
        stage="production",
        area="Core",
        now=FIXED_NOW,
        authorize=_approval_for,
    )
    agents_before = agents_path.read_bytes()
    board_before = board_path.read_bytes()

    with pytest.raises(ConfigError, match="refusing silent data_class downgrade"):
        repo_add.apply_repo_add(
            agents_path,
            board_path,
            repo="ACME/VAULT",  # case-variant cannot bypass downgrade guard
            data_class=target_class,
            stage="production",
            area="Core",
            allow_reclassify=False,
            now=FIXED_NOW,
            authorize=_approval_for,
        )

    assert agents_path.read_bytes() == agents_before
    assert board_path.read_bytes() == board_before


def test_explicit_allow_reclassify_with_approval_permits_downgrade_and_upgrades_need_no_flag(tmp_path: Path) -> None:
    _, agents_path, board_path = _setup_config_dir(tmp_path)
    repo_add.apply_repo_add(
        agents_path,
        board_path,
        repo="acme/project-x",
        data_class="public",
        stage="development",
        area="Core",
        now=FIXED_NOW,
        authorize=_approval_for,
    )
    # Upgrade public -> sensitive needs NO --allow-reclassify
    up = repo_add.apply_repo_add(
        agents_path,
        board_path,
        repo="acme/project-x",
        data_class="sensitive",
        stage="production",
        area="Core",
        allow_reclassify=False,
        now=FIXED_NOW,
        authorize=_approval_for,
    )
    assert up.changed is True
    assert agentsfile.load_agents(agents_path).repo_setting("acme/project-x").data_class == "sensitive"

    # Downgrade sensitive -> internal succeeds ONLY with allow_reclassify=True AND approval
    down = repo_add.apply_repo_add(
        agents_path,
        board_path,
        repo="acme/project-x",
        data_class="internal",
        stage="production",
        area="Core",
        allow_reclassify=True,
        now=FIXED_NOW,
        authorize=_approval_for,
    )
    assert down.changed is True
    assert down.action.allow_reclassify is True
    assert down.action.previous_data_class == "sensitive"
    assert agentsfile.load_agents(agents_path).repo_setting("acme/project-x").data_class == "internal"


# -- Atomic rollback on validation failure and second-file write error --------


def test_validation_failure_leaves_both_files_untouched(tmp_path: Path) -> None:
    _, agents_path, board_path = _setup_config_dir(tmp_path)
    agents_orig = agents_path.read_bytes()
    board_orig = board_path.read_bytes()

    # Unknown Area option fails schema.parse_board cross-check before touching disk
    with pytest.raises(ConfigError, match="not an option of 'Area'"):
        repo_add.apply_repo_add(
            agents_path,
            board_path,
            repo="acme/bad-area",
            data_class="public",
            stage="development",
            area="NoSuchArea",
            now=FIXED_NOW,
            authorize=_approval_for,
        )

    assert agents_path.read_bytes() == agents_orig
    assert board_path.read_bytes() == board_orig


def test_second_file_write_error_rolls_back_both_files_atomically(tmp_path: Path) -> None:
    _, agents_path, board_path = _setup_config_dir(tmp_path)
    agents_orig = agents_path.read_bytes()
    board_orig = board_path.read_bytes()

    def _boom_after_agents_commit() -> None:
        # Confirm agents.yaml was already committed before failure so rollback is genuinely exercised
        assert b"acme/rollback-test" in agents_path.read_bytes()
        raise OSError("simulated disk full before board.yaml replace")

    with pytest.raises(ConfigError, match="rolled back both files cleanly"):
        repo_add.apply_repo_add(
            agents_path,
            board_path,
            repo="acme/rollback-test",
            data_class="public",
            stage="development",
            area="Core",
            now=FIXED_NOW,
            authorize=_approval_for,
            _after_first_write=_boom_after_agents_commit,
        )

    assert agents_path.read_bytes() == agents_orig
    assert board_path.read_bytes() == board_orig
    assert stat.S_IMODE(agents_path.stat().st_mode) == 0o600


def test_invalid_stage_rejected(tmp_path: Path) -> None:
    _, agents_path, board_path = _setup_config_dir(tmp_path)
    with pytest.raises(ConfigError, match="--stage must be one of"):
        repo_add.plan_repo_add(
            agents_path,
            board_path,
            repo="acme/staged",
            data_class="public",
            stage="staging",
        )


# -- Filesystem confinement: symlinks, hardlinks, FIFOs, permissions ----------


def test_refuses_symlinks_hardlinks_world_writable_dirs_and_fifos(tmp_path: Path) -> None:
    cfg, agents_path, board_path = _setup_config_dir(tmp_path)

    # 1. Symlinked agents.yaml
    real_agents = tmp_path / "real_agents.yaml"
    real_agents.write_bytes(agents_path.read_bytes())
    real_agents.chmod(0o600)
    agents_path.unlink()
    agents_path.symlink_to(real_agents)
    with pytest.raises(ConfigError, match="without following symlinks"):
        repo_add.plan_repo_add(agents_path, board_path, repo="acme/a", data_class="public", stage="development")
    agents_path.unlink()
    agents_path.write_bytes(real_agents.read_bytes())
    agents_path.chmod(0o600)

    # 2. Symlinked config directory
    sym_dir = tmp_path / "sym-cfg"
    sym_dir.symlink_to(cfg)
    with pytest.raises(ConfigError, match="without following symlinks"):
        repo_add.plan_repo_add(
            sym_dir / "agents.yaml",
            sym_dir / "board.yaml",
            repo="acme/a",
            data_class="public",
            stage="development",
        )

    # 3. Hardlinked board.yaml (st_nlink == 2)
    hardlink = cfg / "board-hardlink.yaml"
    os.link(board_path, hardlink)
    try:
        with pytest.raises(ConfigError, match="must not be hardlinked"):
            repo_add.plan_repo_add(agents_path, board_path, repo="acme/a", data_class="public", stage="development")
    finally:
        hardlink.unlink()

    # 4. World-writable config directory (0o777) and group-writable config directory (0o775)
    for bad_mode in (0o777, 0o775):
        cfg.chmod(bad_mode)
        try:
            with pytest.raises(ConfigError, match="permissions are unsafe"):
                repo_add.plan_repo_add(agents_path, board_path, repo="acme/a", data_class="public", stage="development")
        finally:
            cfg.chmod(0o700)

    # 5. World-writable target file (0o666)
    agents_path.chmod(0o666)
    try:
        with pytest.raises(ConfigError, match="permissions are unsafe"):
            repo_add.plan_repo_add(agents_path, board_path, repo="acme/a", data_class="public", stage="development")
    finally:
        agents_path.chmod(0o600)

    # 6. FIFO refused without hanging (O_NONBLOCK + S_ISREG)
    fifo = cfg / "fifo.yaml"
    os.mkfifo(fifo, 0o600)
    try:
        with pytest.raises(ConfigError, match="not a regular file"):
            repo_add.plan_repo_add(agents_path, fifo, repo="acme/a", data_class="public", stage="development")
    finally:
        fifo.unlink()


# -- Single-use exact-parameter hardware-key approval receipt tests -----------


def test_single_use_receipt_accepts_once_and_rejects_replay(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _, agents_path, board_path = _setup_config_dir(tmp_path)
    state_dir = tmp_path / "approvals"
    trust_cfg = _fake_trust(tmp_path)
    _mock_hardware_verify(monkeypatch)
    fake_sig = "-----BEGIN SSH SIGNATURE-----\nFAKE-HW-SIG\n-----END SSH SIGNATURE-----\n"

    plan = repo_add.plan_repo_add(
        agents_path,
        board_path,
        repo="acme/token-repo",
        data_class="public",
        stage="development",
        gate="CI green",
        gate_app_id=15368,
        area="Core",
    )
    token, payload = repo_add.build_receipt_payload(plan.action, now=FIXED_NOW, ttl_seconds=120)
    store = repo_add.ApprovalReceiptStore(state_dir)
    store.put_signed_receipt(payload, fake_sig, trust_cfg=trust_cfg, now=FIXED_NOW)

    # First consumption succeeds
    verified = store.verify_and_consume_token(token, plan.action, trust_cfg=trust_cfg, now=FIXED_NOW)
    assert verified.method == "hardware-key"
    assert verified.signer == "yubikey-primary"
    assert verified.nonce == token

    # Second use (replay) is rejected
    with pytest.raises(repo_add.ApprovalError, match="replayed"):
        store.verify_and_consume_token(token, plan.action, trust_cfg=trust_cfg, now=FIXED_NOW)

    # Re-putting the same nonce is also rejected
    with pytest.raises(repo_add.ApprovalError, match="replayed"):
        store.put_signed_receipt(payload, fake_sig, trust_cfg=trust_cfg, now=FIXED_NOW)


@pytest.mark.parametrize(
    ("field", "mutated_value"),
    [
        ("repo", "acme/other-repo"),
        ("data_class", "internal"),
        ("stage", "production"),
        ("gate", "different-check"),
        ("gate_app_id", 99999),
        ("area", "Docs"),
        ("agents_path", "/tmp/other/agents.yaml"),
        ("board_path", "/tmp/other/board.yaml"),
        ("backup_dir", "/tmp/other/backups"),
        ("allow_reclassify", True),
        ("previous_data_class", "private"),
    ],
)
def test_receipt_rejects_tampering_of_every_bound_parameter(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    field: str,
    mutated_value: Any,
) -> None:
    _, agents_path, board_path = _setup_config_dir(tmp_path)
    state_dir = tmp_path / "approvals"
    trust_cfg = _fake_trust(tmp_path)
    _mock_hardware_verify(monkeypatch)
    fake_sig = "-----BEGIN SSH SIGNATURE-----\nFAKE-HW-SIG\n-----END SSH SIGNATURE-----\n"

    action = repo_add.RepoAddAction(
        repo="acme/bound-repo",
        data_class="public",
        stage="development",
        gate="CI green",
        gate_app_id=15368,
        area="Core",
        agents_path=str(agents_path),
        board_path=str(board_path),
        backup_dir=str(agents_path.parent / "backups"),
        allow_reclassify=False,
        previous_data_class=None,
    )
    token, payload = repo_add.build_receipt_payload(action, now=FIXED_NOW, ttl_seconds=120)
    store = repo_add.ApprovalReceiptStore(state_dir)
    store.put_signed_receipt(payload, fake_sig, trust_cfg=trust_cfg, now=FIXED_NOW)

    kwargs: dict[str, Any] = {
        "repo": action.repo,
        "data_class": action.data_class,
        "stage": action.stage,
        "gate": action.gate,
        "gate_app_id": action.gate_app_id,
        "area": action.area,
        "agents_path": action.agents_path,
        "board_path": action.board_path,
        "backup_dir": action.backup_dir,
        "allow_reclassify": action.allow_reclassify,
        "previous_data_class": action.previous_data_class,
    }
    kwargs[field] = mutated_value
    tampered = repo_add.RepoAddAction(**kwargs)

    with pytest.raises(repo_add.ApprovalError, match="parameter-mismatch"):
        store.verify_and_consume_token(token, tampered, trust_cfg=trust_cfg, now=FIXED_NOW)


def test_receipt_rejects_expired_future_software_key_and_wrong_purpose(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, agents_path, board_path = _setup_config_dir(tmp_path)
    state_dir = tmp_path / "approvals"
    trust_cfg = _fake_trust(tmp_path)
    _mock_hardware_verify(monkeypatch)
    fake_sig = "-----BEGIN SSH SIGNATURE-----\nFAKE-HW-SIG\n-----END SSH SIGNATURE-----\n"

    action = repo_add.RepoAddAction(
        repo="acme/ttl-repo",
        data_class="public",
        stage="development",
        gate="CI green",
        gate_app_id=None,
        area="Core",
        agents_path=str(agents_path),
        board_path=str(board_path),
    )
    token, payload = repo_add.build_receipt_payload(action, now=FIXED_NOW, ttl_seconds=60)
    store = repo_add.ApprovalReceiptStore(state_dir)
    store.put_signed_receipt(payload, fake_sig, trust_cfg=trust_cfg, now=FIXED_NOW)

    # Expired token rejected
    with pytest.raises(repo_add.ApprovalError, match="expired"):
        store.verify_and_consume_token(token, action, trust_cfg=trust_cfg, now=FIXED_NOW + dt.timedelta(seconds=60))

    # Not-yet-valid token rejected
    with pytest.raises(repo_add.ApprovalError, match="expired"):
        store.verify_and_consume_token(token, action, trust_cfg=trust_cfg, now=FIXED_NOW - dt.timedelta(seconds=1))

    # TTL > 900 rejected
    with pytest.raises(ConfigError, match="--approval-ttl"):
        repo_add.build_receipt_payload(action, now=FIXED_NOW, ttl_seconds=901)

    # Wrong purpose rejected
    wrong_purpose = geminisign.canonical(
        {
            "action_digest": action.digest(),
            "created": "2026-12-30T15:00:00Z",
            "expires_at": "2026-12-30T15:05:00Z",
            "nonce": "b" * 48,
            "purpose": geminisign.MODEL_APPROVAL_NAMESPACE,
            "version": 1,
        }
    )
    with pytest.raises(repo_add.ApprovalError, match="wrong approval receipt purpose"):
        repo_add.parse_receipt_payload(wrong_purpose)

    # Software-only key rejected
    _mock_hardware_verify(monkeypatch, hardware=False, user_present=None)
    _, payload2 = repo_add.build_receipt_payload(action, now=FIXED_NOW, ttl_seconds=60)
    with pytest.raises(repo_add.ApprovalError, match="hardware security key"):
        store.put_signed_receipt(payload2, fake_sig, trust_cfg=trust_cfg, now=FIXED_NOW)


# -- Live UDS approvalbroker integration tests --------------------------------


def _serve_one_broker_reply(
    sock_path: Path,
    reply: dict[str, str],
    received: list[dict[str, Any]],
) -> tuple[threading.Thread, threading.Event]:
    ready = threading.Event()

    def _run() -> None:
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock_path))
        os.chmod(sock_path, 0o600)
        srv.listen(4)
        srv.settimeout(5.0)
        ready.set()
        try:
            conn, _ = srv.accept()
            with conn:
                body = transport.read_socket_frame(conn)
                received.append(canonical.parse_request(body))
                transport.write_reply(conn, reply)
        finally:
            srv.close()

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    assert ready.wait(timeout=2.0)
    return thread, ready


def test_approvalbroker_live_uds_approves_exact_parameters_and_blocks_replay(tmp_path: Path) -> None:
    _, agents_path, board_path = _setup_config_dir(tmp_path)
    state_dir = tmp_path / "broker-state"
    sock_dir = tmp_path / "sock"
    sock_dir.mkdir(mode=0o700)
    sock_dir.chmod(0o700)
    sock_path = sock_dir / "broker.sock"

    plan = repo_add.plan_repo_add(
        agents_path,
        board_path,
        repo="acme/brokered-repo",
        data_class="internal",
        stage="development",
        gate="CI green",
        area="Core",
    )
    received: list[dict[str, Any]] = []
    thread, _ = _serve_one_broker_reply(sock_path, {"status": "approved", "code": "ok"}, received)
    nonce = "c" * 48
    approval = repo_add.authorize_via_broker(
        plan.action,
        state_dir=state_dir,
        now=FIXED_NOW,
        ttl_seconds=180,
        nonce=nonce,
        socket_path=sock_path,
        expected_uid=os.geteuid(),
        issue="acme/brokered-repo#1",
    )
    thread.join(timeout=3.0)

    assert approval.method == "broker"
    assert approval.nonce == nonce
    assert len(received) == 1
    req = received[0]
    assert req["route"] == "repo-add"
    assert req["model"] == "repo-add"
    assert req["caller"]["client"] == "safo-repo-add"
    assert req["caller"]["task"] == "repo-add"
    assert req["caller"]["issue"] == "acme/brokered-repo#1"
    broker_payload = json.loads(req["messages"][0]["content"])
    assert broker_payload["action_digest"] == plan.action.digest()
    assert broker_payload["nonce"] == nonce
    assert broker_payload["params"]["repo"] == "acme/brokered-repo"
    assert broker_payload["params"]["data_class"] == "internal"

    # Reusing the same broker nonce fails closed BEFORE contacting socket
    with pytest.raises(repo_add.ApprovalError, match="replayed"):
        repo_add.authorize_via_broker(
            plan.action,
            state_dir=state_dir,
            now=FIXED_NOW,
            nonce=nonce,
            socket_path=sock_path,
            expected_uid=os.geteuid(),
        )


def test_approvalbroker_refusal_and_missing_socket_fail_closed(tmp_path: Path) -> None:
    _, agents_path, board_path = _setup_config_dir(tmp_path)
    state_dir = tmp_path / "broker-state"
    sock_dir = tmp_path / "sock"
    sock_dir.mkdir(mode=0o700)
    sock_dir.chmod(0o700)
    sock_path = sock_dir / "broker.sock"

    plan = repo_add.plan_repo_add(
        agents_path,
        board_path,
        repo="acme/denied-repo",
        data_class="public",
        stage="development",
        area="Core",
    )

    # Missing socket fails closed
    with pytest.raises(repo_add.ApprovalError, match="approval broker refused"):
        repo_add.authorize_via_broker(
            plan.action,
            state_dir=state_dir,
            now=FIXED_NOW,
            socket_path=sock_path,
            expected_uid=os.geteuid(),
        )

    # Refusal reply fails closed
    received: list[dict[str, Any]] = []
    thread, _ = _serve_one_broker_reply(sock_path, {"status": "refused", "code": "denied"}, received)
    with pytest.raises(repo_add.ApprovalError, match="status=refused code=denied"):
        repo_add.authorize_via_broker(
            plan.action,
            state_dir=state_dir,
            now=FIXED_NOW,
            socket_path=sock_path,
            expected_uid=os.geteuid(),
        )
    thread.join(timeout=3.0)


# -- CLI wiring, dry-run, copy-paste command, interactive TTY, and hygiene ----


def test_cli_mode_registered_and_in_hooks_top_level_commands() -> None:
    assert "repo" in load_all()
    assert "repo" in hooks_mode.TOP_LEVEL_COMMANDS


def test_cli_dry_run_and_unapproved_prints_copy_paste_command(tmp_path: Path) -> None:
    cfg, agents_path, board_path = _setup_config_dir(tmp_path)
    agents_orig = agents_path.read_bytes()
    board_orig = board_path.read_bytes()
    state_dir = tmp_path / "state"

    # Dry-run succeeds, prints diff, touches neither file
    out = io.StringIO()
    err = io.StringIO()
    code = cli.main(
        [
            "repo",
            "add",
            "acme/cli-test",
            "--data-class",
            "public",
            "--stage",
            "development",
            "--area",
            "Core",
            "--config-dir",
            str(cfg),
            "--dry-run",
        ],
        env={"HOME": str(tmp_path)},
        out=out,
        err=err,
        now=FIXED_NOW,
    )
    assert code == 0, err.getvalue()
    assert "acme/cli-test" in out.getvalue()
    assert "nothing written" in out.getvalue()
    assert agents_path.read_bytes() == agents_orig
    assert board_path.read_bytes() == board_orig

    # Unapproved non-interactive invocation fails closed (exit 2) and prints copy-paste command
    out2 = io.StringIO()
    err2 = io.StringIO()
    code2 = cli.main(
        [
            "repo",
            "add",
            "acme/cli-test",
            "--data-class",
            "public",
            "--stage",
            "development",
            "--area",
            "Core",
            "--config-dir",
            str(cfg),
            "--approval-state-dir",
            str(state_dir),
            "--non-interactive",
        ],
        env={"HOME": str(tmp_path)},
        out=out2,
        err=err2,
        now=FIXED_NOW,
    )
    assert code2 == 2
    assert "safo repo add acme/cli-test --data-class public --stage development --area Core" in err2.getvalue()
    assert agents_path.read_bytes() == agents_orig
    assert board_path.read_bytes() == board_orig


def test_cli_interactive_owner_tty_requires_hardware_key_and_downgrade_phrase(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg, agents_path, board_path = _setup_config_dir(tmp_path)
    state_dir = tmp_path / "approvals"
    trust_cfg = _fake_trust(tmp_path)
    _mock_hardware_verify(monkeypatch)
    fake_sig = "-----BEGIN SSH SIGNATURE-----\nFAKE-HW-SIG\n-----END SSH SIGNATURE-----\n"
    from safo.modes import approve as approve_mode
    from safo.modes import repo as repo_mode

    class _FakeTTY(io.StringIO):
        def isatty(self) -> bool:
            return True

    monkeypatch.setattr(repo_add, "is_agent_session", lambda _env: False)
    monkeypatch.setattr(approve_mode, "_terminal_available", lambda: True)
    monkeypatch.setattr(repo_mode, "_trust_cfg", lambda: trust_cfg)

    # X1-1 negative test: detached fake PTY with stripped env and NO enrolled hardware key is REFUSED
    agents_orig = agents_path.read_bytes()
    board_orig = board_path.read_bytes()
    monkeypatch.setattr(approve_mode, "_scan_candidates", lambda *_a, **_kw: ([], []))
    out_nokey = _FakeTTY()
    err_nokey = io.StringIO()
    code_nokey = cli.main(
        [
            "repo",
            "add",
            "acme/tty-repo",
            "--data-class",
            "private",
            "--stage",
            "production",
            "--area",
            "Core",
            "--config-dir",
            str(cfg),
            "--approval-state-dir",
            str(state_dir),
        ],
        env={"HOME": str(tmp_path)},
        out=out_nokey,
        err=err_nokey,
        stdin=_FakeTTY("y\n"),
        now=FIXED_NOW,
    )
    assert code_nokey == 2
    assert "no enrolled hardware key" in err_nokey.getvalue()
    assert agents_path.read_bytes() == agents_orig
    assert board_path.read_bytes() == board_orig

    # With verified in-band hardware key signature, owner TTY succeeds
    monkeypatch.setattr(repo_mode, "_sign_with_hardware_key", lambda *_a, **_kw: fake_sig)
    out = _FakeTTY()
    err = io.StringIO()
    code = cli.main(
        [
            "repo",
            "add",
            "acme/tty-repo",
            "--data-class",
            "private",
            "--stage",
            "production",
            "--area",
            "Core",
            "--config-dir",
            str(cfg),
            "--approval-state-dir",
            str(state_dir),
        ],
        env={"HOME": str(tmp_path)},
        out=out,
        err=err,
        stdin=_FakeTTY("y\n"),
        now=FIXED_NOW,
    )
    assert code == 0, err.getvalue()
    assert "auth=hardware-key" in out.getvalue()
    assert "read back and verified" in out.getvalue()

    # Interactive downgrade requires explicit "downgrade acme/tty-repo" phrase, not plain "y"
    out_deny = _FakeTTY()
    err_deny = io.StringIO()
    code_deny = cli.main(
        [
            "repo",
            "add",
            "acme/tty-repo",
            "--data-class",
            "public",
            "--stage",
            "production",
            "--area",
            "Core",
            "--config-dir",
            str(cfg),
            "--approval-state-dir",
            str(state_dir),
            "--allow-reclassify",
        ],
        env={"HOME": str(tmp_path)},
        out=out_deny,
        err=err_deny,
        stdin=_FakeTTY("y\n"),
        now=FIXED_NOW,
    )
    assert code_deny == 2
    assert "reclassification declined" in err_deny.getvalue()
    assert agentsfile.load_agents(agents_path).repo_setting("acme/tty-repo").data_class == "private"

    out_ok = _FakeTTY()
    err_ok = io.StringIO()
    code_ok = cli.main(
        [
            "repo",
            "add",
            "acme/tty-repo",
            "--data-class",
            "public",
            "--stage",
            "production",
            "--area",
            "Core",
            "--config-dir",
            str(cfg),
            "--approval-state-dir",
            str(state_dir),
            "--allow-reclassify",
        ],
        env={"HOME": str(tmp_path)},
        out=out_ok,
        err=err_ok,
        stdin=_FakeTTY("downgrade acme/tty-repo\n"),
        now=FIXED_NOW,
    )
    assert code_ok == 0, err_ok.getvalue()
    assert agentsfile.load_agents(agents_path).repo_setting("acme/tty-repo").data_class == "public"


def test_cli_with_approval_token_and_json_output(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg, agents_path, board_path = _setup_config_dir(tmp_path)
    state_dir = tmp_path / "approvals"
    trust_cfg = _fake_trust(tmp_path)
    _mock_hardware_verify(monkeypatch)
    fake_sig = "-----BEGIN SSH SIGNATURE-----\nFAKE-HW-SIG\n-----END SSH SIGNATURE-----\n"

    from safo.modes import repo as repo_mode

    monkeypatch.setattr(repo_mode, "_trust_cfg", lambda: trust_cfg)

    plan = repo_add.plan_repo_add(
        agents_path,
        board_path,
        repo="acme/json-repo",
        data_class="public",
        stage="development",
        area="Core",
    )
    token, payload = repo_add.build_receipt_payload(plan.action, now=FIXED_NOW, ttl_seconds=120)
    repo_add.ApprovalReceiptStore(state_dir).put_signed_receipt(payload, fake_sig, trust_cfg=trust_cfg, now=FIXED_NOW)

    out = io.StringIO()
    err = io.StringIO()
    code = cli.main(
        [
            "repo",
            "add",
            "acme/json-repo",
            "--data-class",
            "public",
            "--stage",
            "development",
            "--area",
            "Core",
            "--config-dir",
            str(cfg),
            "--approval-state-dir",
            str(state_dir),
            "--approval-token",
            token,
            "--json",
        ],
        env={"HOME": str(tmp_path)},
        out=out,
        err=err,
        now=FIXED_NOW,
    )
    assert code == 0, err.getvalue()
    parsed = json.loads(out.getvalue())
    assert parsed["status"] == "applied"
    assert parsed["changed"] is True
    assert parsed["approval"]["method"] == "hardware-key"
    assert parsed["approval"]["nonce"] == token


def test_implicit_private_repo_cannot_be_silently_downgraded(tmp_path: Path) -> None:
    _, agents_path, board_path = _setup_config_dir(tmp_path)
    # Write an existing repo with stage only (data_class defaults fail-closed to private)
    raw = agents_path.read_text(encoding="utf-8")
    raw += "\nrepos:\n  acme/implicit-priv:\n    stage: production\n"
    agents_path.write_text(raw, encoding="utf-8")
    agents_path.chmod(0o600)

    with pytest.raises(ConfigError, match="refusing silent data_class downgrade"):
        repo_add.plan_repo_add(
            agents_path,
            board_path,
            repo="acme/implicit-priv",
            data_class="public",
            stage="production",
            area="Core",
        )


def test_receipt_store_refuses_symlinks_hardlinks_and_world_writable_state_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, agents_path, board_path = _setup_config_dir(tmp_path)
    state_dir = tmp_path / "approvals"
    trust_cfg = _fake_trust(tmp_path)
    _mock_hardware_verify(monkeypatch)
    fake_sig = "-----BEGIN SSH SIGNATURE-----\nFAKE-HW-SIG\n-----END SSH SIGNATURE-----\n"

    action = repo_add.RepoAddAction(
        repo="acme/store-sec",
        data_class="public",
        stage="development",
        gate="CI green",
        gate_app_id=None,
        area="Core",
        agents_path=str(agents_path),
        board_path=str(board_path),
    )
    token, payload = repo_add.build_receipt_payload(action, now=FIXED_NOW, ttl_seconds=120)
    store = repo_add.ApprovalReceiptStore(state_dir)
    store.put_signed_receipt(payload, fake_sig, trust_cfg=trust_cfg, now=FIXED_NOW)

    # World-writable state dir refused
    state_dir.chmod(0o777)
    try:
        with pytest.raises(ConfigError, match="permissions are unsafe"):
            store.verify_and_consume_token(token, action, trust_cfg=trust_cfg, now=FIXED_NOW)
    finally:
        state_dir.chmod(0o700)

    # Hardlinked receipt refused
    receipt_path = state_dir / token
    link_path = state_dir / "hardlink-receipt"
    os.link(receipt_path, link_path)
    try:
        with pytest.raises(repo_add.ApprovalError, match="must not be hardlinked"):
            store.verify_and_consume_token(token, action, trust_cfg=trust_cfg, now=FIXED_NOW)
    finally:
        link_path.unlink()

    # Symlinked receipt refused
    target = tmp_path / "external-receipt"
    target.write_bytes(receipt_path.read_bytes())
    target.chmod(0o600)
    receipt_path.unlink()
    receipt_path.symlink_to(target)
    with pytest.raises(repo_add.ApprovalError, match="without following symlinks"):
        store.verify_and_consume_token(token, action, trust_cfg=trust_cfg, now=FIXED_NOW)


def test_cli_repo_approve_mints_token_and_refuses_agent_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg, agents_path, board_path = _setup_config_dir(tmp_path)
    state_dir = tmp_path / "approvals"
    trust_cfg = _fake_trust(tmp_path)
    _mock_hardware_verify(monkeypatch)
    fake_sig = "-----BEGIN SSH SIGNATURE-----\nFAKE-HW-SIG\n-----END SSH SIGNATURE-----\n"

    from safo.modes import approve as approve_mode
    from safo.modes import repo as repo_mode

    class _FakeTTY(io.StringIO):
        def isatty(self) -> bool:
            return True

    # Agent env refuses repo approve
    out_agent = _FakeTTY()
    err_agent = io.StringIO()
    code_agent = cli.main(
        [
            "repo",
            "approve",
            "acme/approved-repo",
            "--data-class",
            "public",
            "--stage",
            "development",
            "--area",
            "Core",
            "--config-dir",
            str(cfg),
            "--approval-state-dir",
            str(state_dir),
        ],
        env={"HOME": str(tmp_path), "CLAUDE_CODE_ENTRYPOINT": "cli"},
        out=out_agent,
        err=err_agent,
        stdin=_FakeTTY("y\n"),
        now=FIXED_NOW,
    )
    assert code_agent == 2
    assert "real owner terminal" in err_agent.getvalue()

    # Real owner terminal mints single-use token, then non-interactive add consumes it
    monkeypatch.setattr(repo_add, "is_agent_session", lambda _env: False)
    monkeypatch.setattr(approve_mode, "_terminal_available", lambda: True)
    monkeypatch.setattr(repo_mode, "_trust_cfg", lambda: trust_cfg)
    monkeypatch.setattr(repo_mode, "_sign_with_hardware_key", lambda *_a, **_kw: fake_sig)

    out_mint = _FakeTTY()
    err_mint = io.StringIO()
    code_mint = cli.main(
        [
            "repo",
            "approve",
            "acme/approved-repo",
            "--data-class",
            "public",
            "--stage",
            "development",
            "--area",
            "Core",
            "--config-dir",
            str(cfg),
            "--approval-state-dir",
            str(state_dir),
            "--json",
        ],
        env={"HOME": str(tmp_path)},
        out=out_mint,
        err=err_mint,
        stdin=_FakeTTY("y\n"),
        now=FIXED_NOW,
    )
    assert code_mint == 0, err_mint.getvalue()
    json_line = out_mint.getvalue().strip().splitlines()[-1]
    minted = json.loads(json_line)
    token = minted["token"]
    # D1-1: custom --approval-state-dir must be preserved in printed command
    assert f"--approval-state-dir {state_dir}" in minted["command"]

    out_add = io.StringIO()
    err_add = io.StringIO()
    code_add = cli.main(
        [
            "repo",
            "add",
            "acme/approved-repo",
            "--data-class",
            "public",
            "--stage",
            "development",
            "--area",
            "Core",
            "--config-dir",
            str(cfg),
            "--approval-state-dir",
            str(state_dir),
            "--approval-token",
            token,
            "--non-interactive",
        ],
        env={"HOME": str(tmp_path)},
        out=out_add,
        err=err_add,
        now=FIXED_NOW,
    )
    assert code_add == 0, err_add.getvalue()
    assert agentsfile.load_agents(agents_path).repo_setting("acme/approved-repo").data_class == "public"
    assert any(r.full_name == "acme/approved-repo" for r in schema.load_board(board_path).repositories)


# -- Round 1 Daybreak + independent regression tests --------------------------


def test_fsync_failure_after_first_replace_rolls_back_both_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """L1-2: directory fsync error immediately after os.replace(agents.yaml) must roll back agents.yaml."""
    _, agents_path, board_path = _setup_config_dir(tmp_path)
    agents_orig = agents_path.read_bytes()
    board_orig = board_path.read_bytes()

    real_replace = os.replace
    real_fsync = os.fsync
    armed = {"fail_next_dir_fsync": False, "fired": False}

    def _spy_replace(src: Any, dst: Any, **kwargs: Any) -> None:
        real_replace(src, dst, **kwargs)
        if dst == agents_path.name and not armed["fired"]:
            armed["fail_next_dir_fsync"] = True

    def _faulty_fsync(fd: int) -> None:
        if armed["fail_next_dir_fsync"] and stat.S_ISDIR(os.fstat(fd).st_mode):
            armed["fail_next_dir_fsync"] = False
            armed["fired"] = True
            raise OSError("simulated dir fsync failure after agents.yaml replace")
        real_fsync(fd)

    monkeypatch.setattr(os, "replace", _spy_replace)
    monkeypatch.setattr(os, "fsync", _faulty_fsync)

    with pytest.raises(ConfigError, match="rolled back both files cleanly"):
        repo_add.apply_repo_add(
            agents_path,
            board_path,
            repo="acme/fsync-rollback",
            data_class="public",
            stage="development",
            area="Core",
            now=FIXED_NOW,
            authorize=_approval_for,
        )

    assert armed["fired"] is True
    assert agents_path.read_bytes() == agents_orig
    assert board_path.read_bytes() == board_orig


def test_crash_recovery_journal_rolls_back_simulated_mid_commit_crash(tmp_path: Path) -> None:
    """L1-1: simulated SIGKILL between agents.yaml and board.yaml replace recovers cleanly from .repo-add.txn."""
    import hashlib

    cfg, agents_path, board_path = _setup_config_dir(tmp_path)
    agents_orig = agents_path.read_bytes()
    board_orig = board_path.read_bytes()

    # Create verified 0600 backups and .repo-add.txn, then mutate only agents.yaml (simulating SIGKILL mid-commit)
    bdir = cfg / "backups"
    bdir.mkdir(mode=0o700)
    bdir.chmod(0o700)
    a_bak = bdir / "agents.yaml.crash.bak"
    b_bak = bdir / "board.yaml.crash.bak"
    a_bak.write_bytes(agents_orig)
    b_bak.write_bytes(board_orig)
    a_bak.chmod(0o600)
    b_bak.chmod(0o600)

    txn = cfg / repo_add.TXN_JOURNAL_NAME
    txn.write_text(
        geminisign.canonical(
            {
                "agents_backup": str(a_bak),
                "agents_path": str(agents_path),
                "agents_sha256": hashlib.sha256(agents_orig).hexdigest(),
                "board_backup": str(b_bak),
                "board_path": str(board_path),
                "board_sha256": hashlib.sha256(board_orig).hexdigest(),
                "version": 1,
            }
        ),
        encoding="ascii",
    )
    txn.chmod(0o600)

    # Simulate partial commit on disk
    agents_path.write_bytes(agents_orig + b"\n# partial-crash-mutation\n")
    agents_path.chmod(0o600)

    # Read-only planning must fail closed while journal is present
    with pytest.raises(ConfigError, match="incomplete previous repo-add transaction"):
        repo_add.plan_repo_add(
            agents_path, board_path, repo="acme/after-crash", data_class="public", stage="development"
        )

    # Recovery rolls back agents.yaml from verified 0600 backup and clears .repo-add.txn
    recovered = repo_add.recover_pending_transaction(agents_path, board_path, authorize=_recover_approval_for)
    assert recovered is True
    assert not txn.exists()
    assert agents_path.read_bytes() == agents_orig
    assert board_path.read_bytes() == board_orig


def test_unauthorized_apply_with_pending_txn_fails_closed_without_mutating_disk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R2-01: unauthorized apply_repo_add must never recover/mutate files or unlink .repo-add.txn."""
    import hashlib

    cfg, agents_path, board_path = _setup_config_dir(tmp_path)
    state_dir = tmp_path / "approvals"
    trust_cfg = _fake_trust(tmp_path)
    _mock_hardware_verify(monkeypatch)
    fake_sig = "-----BEGIN SSH SIGNATURE-----\nFAKE-HW-SIG\n-----END SSH SIGNATURE-----\n"

    agents_orig = agents_path.read_bytes()
    board_orig = board_path.read_bytes()
    bdir = cfg / "backups"
    bdir.mkdir(mode=0o700)
    bdir.chmod(0o700)
    a_bak = bdir / "agents.yaml.crash2.bak"
    b_bak = bdir / "board.yaml.crash2.bak"
    a_bak.write_bytes(agents_orig)
    b_bak.write_bytes(board_orig)
    a_bak.chmod(0o600)
    b_bak.chmod(0o600)

    txn = cfg / repo_add.TXN_JOURNAL_NAME
    txn_bytes = geminisign.canonical(
        {
            "agents_backup": str(a_bak),
            "agents_path": str(agents_path),
            "agents_sha256": hashlib.sha256(agents_orig).hexdigest(),
            "board_backup": str(b_bak),
            "board_path": str(board_path),
            "board_sha256": hashlib.sha256(board_orig).hexdigest(),
            "version": 1,
        }
    ).encode("ascii")
    txn.write_bytes(txn_bytes)
    txn.chmod(0o600)

    mutated_agents = agents_orig + b"\n# partial-crash-mutation-2\n"
    agents_path.write_bytes(mutated_agents)
    agents_path.chmod(0o600)

    def _deny(_plan: repo_add.RepoAddPlan) -> repo_add.VerifiedApproval:
        raise repo_add.ApprovalError("unauthorized caller")

    with pytest.raises(ConfigError, match="incomplete previous repo-add transaction"):
        repo_add.apply_repo_add(
            agents_path,
            board_path,
            repo="acme/unauth-after-crash",
            data_class="public",
            stage="development",
            area="Core",
            now=FIXED_NOW,
            authorize=_deny,
        )

    # Disk must be completely untouched: neither config file nor .repo-add.txn changed
    assert txn.exists()
    assert txn.read_bytes() == txn_bytes
    assert agents_path.read_bytes() == mutated_agents
    assert board_path.read_bytes() == board_orig

    # Non-interactive `safo repo recover` without broker is refused and leaves disk untouched
    out_unauth = io.StringIO()
    err_unauth = io.StringIO()
    code_unauth = cli.main(
        [
            "repo",
            "recover",
            "--config-dir",
            str(cfg),
            "--approval-state-dir",
            str(state_dir),
            "--non-interactive",
        ],
        env={"HOME": str(tmp_path)},
        out=out_unauth,
        err=err_unauth,
        now=FIXED_NOW,
    )
    assert code_unauth == 2
    assert txn.exists()
    assert agents_path.read_bytes() == mutated_agents

    # Owner-authorized `safo repo recover` restores verified backups and clears .repo-add.txn
    from safo.modes import approve as approve_mode
    from safo.modes import repo as repo_mode

    class _FakeTTY(io.StringIO):
        def isatty(self) -> bool:
            return True

    monkeypatch.setattr(repo_add, "is_agent_session", lambda _env: False)
    monkeypatch.setattr(approve_mode, "_terminal_available", lambda: True)
    monkeypatch.setattr(repo_mode, "_trust_cfg", lambda: trust_cfg)
    monkeypatch.setattr(repo_mode, "_sign_with_hardware_key", lambda *_a, **_kw: fake_sig)

    out_rec = _FakeTTY()
    err_rec = io.StringIO()
    code_rec = cli.main(
        [
            "repo",
            "recover",
            "--config-dir",
            str(cfg),
            "--approval-state-dir",
            str(state_dir),
        ],
        env={"HOME": str(tmp_path)},
        out=out_rec,
        err=err_rec,
        stdin=_FakeTTY("y\n"),
        now=FIXED_NOW,
    )
    assert code_rec == 0, err_rec.getvalue()
    assert not txn.exists()
    assert agents_path.read_bytes() == agents_orig
    assert board_path.read_bytes() == board_orig


def test_journal_cleanup_fsync_failure_never_rolls_back_verified_commit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R2-02: an os.fsync error while clearing .repo-add.txn after verified commit must NOT roll back."""
    _, agents_path, board_path = _setup_config_dir(tmp_path)

    real_unlink = os.unlink
    real_fsync = os.fsync
    armed = {"fail_next_dir_fsync": False, "fired": False}

    def _spy_unlink(path: Any, **kwargs: Any) -> None:
        real_unlink(path, **kwargs)
        if path == repo_add.TXN_JOURNAL_NAME and not armed["fired"]:
            armed["fail_next_dir_fsync"] = True

    def _faulty_fsync(fd: int) -> None:
        if armed["fail_next_dir_fsync"] and stat.S_ISDIR(os.fstat(fd).st_mode):
            armed["fail_next_dir_fsync"] = False
            armed["fired"] = True
            raise OSError("simulated dir fsync failure after journal unlink")
        real_fsync(fd)

    monkeypatch.setattr(os, "unlink", _spy_unlink)
    monkeypatch.setattr(os, "fsync", _faulty_fsync)

    with pytest.raises(ConfigError, match="both files committed and verified"):
        repo_add.apply_repo_add(
            agents_path,
            board_path,
            repo="acme/cleanup-fsync",
            data_class="public",
            stage="development",
            area="Core",
            now=FIXED_NOW,
            authorize=_approval_for,
        )

    assert armed["fired"] is True
    # Both committed files MUST remain intact (no rollback after journal deletion)
    assert agentsfile.load_agents(agents_path).repo_setting("acme/cleanup-fsync").listed is True
    assert any(r.full_name == "acme/cleanup-fsync" for r in schema.load_board(board_path).repositories)


def test_yaml_comments_never_leak_in_diff_output(tmp_path: Path) -> None:
    """E1-1: unrelated comments in agents.yaml/board.yaml must never appear in dry-run or apply diffs."""
    cfg, agents_path, board_path = _setup_config_dir(tmp_path)
    sentinel_a = "SENSITIVE-AGENTS-COMMENT-MARKER-991"
    sentinel_b = "SENSITIVE-BOARD-COMMENT-MARKER-992"
    agents_path.write_text(f"# {sentinel_a}\n" + agents_path.read_text(encoding="utf-8"), encoding="utf-8")
    agents_path.chmod(0o600)
    board_path.write_text(f"# {sentinel_b}\n" + board_path.read_text(encoding="utf-8"), encoding="utf-8")
    board_path.chmod(0o600)

    plan = repo_add.plan_repo_add(
        agents_path,
        board_path,
        repo="acme/comment-safe",
        data_class="public",
        stage="development",
        area="Core",
    )
    assert sentinel_a not in plan.combined_diff
    assert sentinel_b not in plan.combined_diff

    out = io.StringIO()
    err = io.StringIO()
    code = cli.main(
        [
            "repo",
            "add",
            "acme/comment-safe",
            "--data-class",
            "public",
            "--stage",
            "development",
            "--area",
            "Core",
            "--config-dir",
            str(cfg),
            "--dry-run",
        ],
        env={"HOME": str(tmp_path)},
        out=out,
        err=err,
        now=FIXED_NOW,
    )
    assert code == 0, err.getvalue()
    assert sentinel_a not in out.getvalue()
    assert sentinel_b not in out.getvalue()


def test_format_owner_command_preserves_explicit_agents_board_with_config_dir(tmp_path: Path) -> None:
    """S1-1: passing both --config-dir and explicit --agents/--board preserves all overrides in printed command."""
    cfg, _, board_path = _setup_config_dir(tmp_path)
    other_dir = tmp_path / "other"
    other_dir.mkdir(mode=0o700)
    other_dir.chmod(0o700)
    other_agents = write_agents(other_dir / "agents.yaml")
    state_dir = tmp_path / "custom-state"

    out = io.StringIO()
    err = io.StringIO()
    code = cli.main(
        [
            "repo",
            "add",
            "acme/override-test",
            "--data-class",
            "public",
            "--stage",
            "development",
            "--area",
            "Core",
            "--config-dir",
            str(cfg),
            "--agents",
            str(other_agents),
            "--board",
            str(board_path),
            "--approval-state-dir",
            str(state_dir),
            "--non-interactive",
        ],
        env={"HOME": str(tmp_path)},
        out=out,
        err=err,
        now=FIXED_NOW,
    )
    assert code == 2
    msg = err.getvalue()
    assert f"--config-dir {cfg}" in msg
    assert f"--agents {other_agents}" in msg
    assert f"--board {board_path}" in msg
    assert f"--approval-state-dir {state_dir}" in msg


def test_append_used_nonce_rotation_failure_never_double_closes_fd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """IND-01: if os.open fails during used-nonces rotation, the already-closed fd must not be closed again."""
    state_dir = tmp_path / "rotate-state"
    state_dir.mkdir(mode=0o700)
    state_dir.chmod(0o700)
    nonce1 = "a" * 48
    nonce2 = "b" * 48
    (state_dir / repo_add.USED_LOG).write_text(nonce1 + "\n", encoding="ascii")
    (state_dir / repo_add.USED_LOG).chmod(0o600)

    monkeypatch.setattr(repo_add, "USED_LOG_CAP", 60)
    real_open = os.open
    real_close = os.close
    closed_fds: list[int] = []

    def _spy_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        if path == repo_add.USED_LOG and (flags & os.O_EXCL):
            raise OSError("simulated open failure after rotation")
        return real_open(path, flags, *args, **kwargs)

    def _spy_close(fd: int) -> None:
        closed_fds.append(fd)
        real_close(fd)

    monkeypatch.setattr(os, "open", _spy_open)
    monkeypatch.setattr(os, "close", _spy_close)

    dir_fd = real_open(state_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        with pytest.raises(OSError, match="simulated open failure after rotation"):
            repo_add.ApprovalReceiptStore._append_used_nonce(dir_fd, nonce2)
    finally:
        real_close(dir_fd)

    assert len(closed_fds) == len(set(closed_fds)), f"double-closed fd detected: {closed_fds}"


# -- Copilot PR #1350 regression tests ----------------------------------------


def test_backup_dir_is_bound_in_action_digest_and_printed_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Copilot #5100053191 / #5100053312: --backup-dir must be bound in action digest and owner command."""
    cfg, agents_path, board_path = _setup_config_dir(tmp_path)
    state_dir = tmp_path / "approvals"
    custom_bak = tmp_path / "custom-backups"
    other_bak = tmp_path / "other-backups"
    trust_cfg = _fake_trust(tmp_path)
    _mock_hardware_verify(monkeypatch)
    fake_sig = "-----BEGIN SSH SIGNATURE-----\nFAKE-HW-SIG\n-----END SSH SIGNATURE-----\n"

    from safo.modes import repo as repo_mode

    monkeypatch.setattr(repo_mode, "_trust_cfg", lambda: trust_cfg)

    plan = repo_add.plan_repo_add(
        agents_path,
        board_path,
        repo="acme/bak-bound",
        data_class="public",
        stage="development",
        area="Core",
        backup_dir=custom_bak,
    )
    assert plan.action.backup_dir == str(custom_bak)
    token, payload = repo_add.build_receipt_payload(plan.action, now=FIXED_NOW, ttl_seconds=120)
    repo_add.ApprovalReceiptStore(state_dir).put_signed_receipt(payload, fake_sig, trust_cfg=trust_cfg, now=FIXED_NOW)

    # Consuming token with a DIFFERENT --backup-dir fails closed with parameter-mismatch
    out_bad = io.StringIO()
    err_bad = io.StringIO()
    code_bad = cli.main(
        [
            "repo",
            "add",
            "acme/bak-bound",
            "--data-class",
            "public",
            "--stage",
            "development",
            "--area",
            "Core",
            "--config-dir",
            str(cfg),
            "--backup-dir",
            str(other_bak),
            "--approval-state-dir",
            str(state_dir),
            "--approval-token",
            token,
            "--non-interactive",
        ],
        env={"HOME": str(tmp_path)},
        out=out_bad,
        err=err_bad,
        now=FIXED_NOW,
    )
    assert code_bad == 2
    assert "parameter-mismatch" in err_bad.getvalue()

    # Refusal command preserves --backup-dir
    out_ref = io.StringIO()
    err_ref = io.StringIO()
    code_ref = cli.main(
        [
            "repo",
            "add",
            "acme/bak-bound",
            "--data-class",
            "public",
            "--stage",
            "development",
            "--area",
            "Core",
            "--config-dir",
            str(cfg),
            "--backup-dir",
            str(custom_bak),
            "--non-interactive",
        ],
        env={"HOME": str(tmp_path)},
        out=out_ref,
        err=err_ref,
        now=FIXED_NOW,
    )
    assert code_ref == 2
    assert f"--backup-dir {custom_bak}" in err_ref.getvalue()


def test_recovery_approval_binds_exact_journal_and_backup_digests(tmp_path: Path) -> None:
    """Copilot #5100053264 / #5100053344: recovery rejects mismatched or swapped journal/backup digests."""
    import hashlib

    cfg, agents_path, board_path = _setup_config_dir(tmp_path)
    agents_orig = agents_path.read_bytes()
    board_orig = board_path.read_bytes()
    bdir = cfg / "backups"
    bdir.mkdir(mode=0o700)
    bdir.chmod(0o700)
    a_bak = bdir / "agents.yaml.rec.bak"
    b_bak = bdir / "board.yaml.rec.bak"
    a_bak.write_bytes(agents_orig)
    b_bak.write_bytes(board_orig)
    a_bak.chmod(0o600)
    b_bak.chmod(0o600)

    txn = cfg / repo_add.TXN_JOURNAL_NAME
    txn.write_text(
        geminisign.canonical(
            {
                "agents_backup": str(a_bak),
                "agents_path": str(agents_path),
                "agents_sha256": hashlib.sha256(agents_orig).hexdigest(),
                "board_backup": str(b_bak),
                "board_path": str(board_path),
                "board_sha256": hashlib.sha256(board_orig).hexdigest(),
                "version": 1,
            }
        ),
        encoding="ascii",
    )
    txn.chmod(0o600)

    mutated = agents_orig + b"\n# mid-crash\n"
    agents_path.write_bytes(mutated)
    agents_path.chmod(0o600)

    # 1. Approval bound to wrong digest is rejected
    def _wrong_digest(_action: repo_add.RepoRecoverAction) -> repo_add.VerifiedApproval:
        return repo_add.VerifiedApproval(
            method="hardware-key",
            nonce="e" * 48,
            signer="yubikey-primary",
            action_digest="0" * 64,
        )

    with pytest.raises(repo_add.ApprovalError, match="parameter-mismatch"):
        repo_add.recover_pending_transaction(agents_path, board_path, authorize=_wrong_digest)
    assert agents_path.read_bytes() == mutated
    assert txn.exists()

    # 2. Tampering backup bytes during authorization is caught by re-verification before restore
    def _swap_during_auth(action: repo_add.RepoRecoverAction) -> repo_add.VerifiedApproval:
        a_bak.write_bytes(agents_orig + b"\n# attacker-substituted\n")
        a_bak.chmod(0o600)
        return _recover_approval_for(action)

    with pytest.raises(ConfigError, match="backup digest does not match journal"):
        repo_add.recover_pending_transaction(agents_path, board_path, authorize=_swap_during_auth)
    assert agents_path.read_bytes() == mutated
    assert txn.exists()


def test_apply_repo_add_rejects_missing_authorize_and_no_unchecked_approval_kwarg(tmp_path: Path) -> None:
    """Copilot #5100053384: apply_repo_add must not accept an unchecked VerifiedApproval parameter."""
    _, agents_path, board_path = _setup_config_dir(tmp_path)
    import inspect

    sig = inspect.signature(repo_add.apply_repo_add)
    assert "approval" not in sig.parameters
    with pytest.raises(repo_add.ApprovalError, match="owner authorization is required"):
        repo_add.apply_repo_add(
            agents_path,
            board_path,
            repo="acme/no-auth",
            data_class="public",
            stage="development",
            area="Core",
            authorize=None,
        )


def test_agents_local_override_enforces_merged_invariants_and_honors_env(tmp_path: Path) -> None:
    """Copilot #5100053444: agents.local.yaml overrides (and SAFO_AGENTS_LOCAL) are checked on merged AgentsFile."""
    _, agents_path, board_path = _setup_config_dir(tmp_path)
    custom_local_dir = tmp_path / "local-ov"
    custom_local_dir.mkdir(mode=0o700)
    custom_local_dir.chmod(0o700)
    local_override = custom_local_dir / "agents.local.yaml"
    local_override.write_text(
        "repos:\n  acme/local-shadow:\n    stage: production\n    data_class: sensitive\n",
        encoding="utf-8",
    )
    local_override.chmod(0o600)

    resolved = repo_add.resolve_agents_local_path({"SAFO_AGENTS_LOCAL": str(local_override)}, agents_path)
    assert resolved == local_override

    # 1. Local override classifying acme/local-shadow as sensitive blocks silent downgrade to public
    with pytest.raises(ConfigError, match="refusing silent data_class downgrade"):
        repo_add.plan_repo_add(
            agents_path,
            board_path,
            repo="acme/local-shadow",
            data_class="public",
            stage="production",
            area="Core",
            agents_local_path=local_override,
        )

    # 2. Even with allow_reclassify=True, merged effective AgentsFile is still shadowed as sensitive -> invariant fails
    with pytest.raises(ConfigError, match=r"fields in agents\.yaml do not match request"):
        repo_add.plan_repo_add(
            agents_path,
            board_path,
            repo="acme/local-shadow",
            data_class="public",
            stage="production",
            area="Core",
            allow_reclassify=True,
            agents_local_path=local_override,
        )


def test_agents_local_path_is_bound_in_action_digest_and_rejects_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Daybreak delta #1: switching --agents-local after approval must fail closed with parameter-mismatch."""
    cfg, agents_path, board_path = _setup_config_dir(tmp_path)
    state_dir = tmp_path / "approvals"
    dir_a = tmp_path / "local-a"
    dir_b = tmp_path / "local-b"
    dir_a.mkdir(mode=0o700)
    dir_b.mkdir(mode=0o700)
    dir_a.chmod(0o700)
    dir_b.chmod(0o700)
    local_a = dir_a / "agents.local.yaml"
    local_b = dir_b / "agents.local.yaml"
    local_a.write_text("repos:\n  acme/other-a:\n    stage: production\n    data_class: private\n", encoding="utf-8")
    local_b.write_text("repos:\n  acme/other-b:\n    stage: development\n    data_class: public\n", encoding="utf-8")
    local_a.chmod(0o600)
    local_b.chmod(0o600)

    trust_cfg = _fake_trust(tmp_path)
    _mock_hardware_verify(monkeypatch)
    fake_sig = "-----BEGIN SSH SIGNATURE-----\nFAKE-HW-SIG\n-----END SSH SIGNATURE-----\n"

    from safo.modes import repo as repo_mode

    monkeypatch.setattr(repo_mode, "_trust_cfg", lambda: trust_cfg)

    plan_a = repo_add.plan_repo_add(
        agents_path,
        board_path,
        repo="acme/local-bound",
        data_class="public",
        stage="development",
        area="Core",
        agents_local_path=local_a,
    )
    assert plan_a.action.agents_local_path == str(local_a)
    token, payload = repo_add.build_receipt_payload(plan_a.action, now=FIXED_NOW, ttl_seconds=120)
    repo_add.ApprovalReceiptStore(state_dir).put_signed_receipt(payload, fake_sig, trust_cfg=trust_cfg, now=FIXED_NOW)

    # Consuming receipt with a DIFFERENT --agents-local file fails closed with parameter-mismatch
    out_bad = io.StringIO()
    err_bad = io.StringIO()
    code_bad = cli.main(
        [
            "repo",
            "add",
            "acme/local-bound",
            "--data-class",
            "public",
            "--stage",
            "development",
            "--area",
            "Core",
            "--config-dir",
            str(cfg),
            "--agents-local",
            str(local_b),
            "--approval-state-dir",
            str(state_dir),
            "--approval-token",
            token,
            "--non-interactive",
        ],
        env={"HOME": str(tmp_path)},
        out=out_bad,
        err=err_bad,
        now=FIXED_NOW,
    )
    assert code_bad == 2
    assert "parameter-mismatch" in err_bad.getvalue()
    assert agentsfile.load_agents(agents_path).repo_setting("acme/local-bound").listed is False

    # Consuming the same receipt with the EXACT approved --agents-local succeeds
    out_ok = io.StringIO()
    err_ok = io.StringIO()
    code_ok = cli.main(
        [
            "repo",
            "add",
            "acme/local-bound",
            "--data-class",
            "public",
            "--stage",
            "development",
            "--area",
            "Core",
            "--config-dir",
            str(cfg),
            "--agents-local",
            str(local_a),
            "--approval-state-dir",
            str(state_dir),
            "--approval-token",
            token,
            "--non-interactive",
        ],
        env={"HOME": str(tmp_path)},
        out=out_ok,
        err=err_ok,
        now=FIXED_NOW,
    )
    assert code_ok == 0, err_ok.getvalue()
    assert agentsfile.load_agents(agents_path).repo_setting("acme/local-bound").listed is True


def test_recover_rejects_non_verified_approval_return_value(tmp_path: Path) -> None:
    """Daybreak minor hardening: recover_pending_transaction enforces VerifiedApproval return type."""
    import hashlib

    cfg, agents_path, board_path = _setup_config_dir(tmp_path)
    agents_orig = agents_path.read_bytes()
    board_orig = board_path.read_bytes()
    bdir = cfg / "backups"
    bdir.mkdir(mode=0o700)
    bdir.chmod(0o700)
    a_bak = bdir / "agents.yaml.type.bak"
    b_bak = bdir / "board.yaml.type.bak"
    a_bak.write_bytes(agents_orig)
    b_bak.write_bytes(board_orig)
    a_bak.chmod(0o600)
    b_bak.chmod(0o600)

    txn = cfg / repo_add.TXN_JOURNAL_NAME
    txn.write_text(
        geminisign.canonical(
            {
                "agents_backup": str(a_bak),
                "agents_path": str(agents_path),
                "agents_sha256": hashlib.sha256(agents_orig).hexdigest(),
                "board_backup": str(b_bak),
                "board_path": str(board_path),
                "board_sha256": hashlib.sha256(board_orig).hexdigest(),
                "version": 1,
            }
        ),
        encoding="ascii",
    )
    txn.chmod(0o600)

    def _bad_return(_action: repo_add.RepoRecoverAction) -> Any:
        return {"action_digest": _action.digest()}

    with pytest.raises(repo_add.ApprovalError, match="did not return a VerifiedApproval"):
        repo_add.recover_pending_transaction(agents_path, board_path, authorize=_bad_return)
    assert txn.exists()


def test_default_trust_paths_match_canonical_hooks_and_geminisign_paths() -> None:
    """Regression test (#1421): repo_add trust paths stay pinned to /etc/safo/model-{allowed,revoked}-signers."""
    from safo import hooks
    from safo.modes import repo as repo_mode

    assert Path("/etc/safo/model-allowed-signers") == repo_add.DEFAULT_SIGNERS
    assert Path("/etc/safo/model-revoked-signers") == repo_add.DEFAULT_REVOKED
    assert repo_add.DEFAULT_SIGNERS == hooks.MODEL_SIGNERS
    assert repo_add.DEFAULT_REVOKED == hooks.MODEL_REVOKED
    assert repo_add.DEFAULT_SIGNERS == geminisign.MODEL_SIGNERS
    assert repo_add.DEFAULT_REVOKED == geminisign.MODEL_REVOKED

    trust_cfg = repo_mode._trust_cfg()
    assert trust_cfg.signers == Path("/etc/safo/model-allowed-signers")
    assert trust_cfg.revoked == Path("/etc/safo/model-revoked-signers")
    assert trust_cfg.uid == 0


def test_repo_add_files_contain_no_em_dashes_or_personal_literals() -> None:
    em_dash = "\N{EM DASH}"
    user_home = re.compile(r"/home/[a-z0-9._-]+", re.IGNORECASE)
    for rel in ("src/safo/repo_add.py", "src/safo/modes/repo.py", "docs/repo-add.md", "tests/test_repo_add.py"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert em_dash not in text, f"em dash found in {rel}"
        assert user_home.search(text) is None, f"hardcoded home path found in {rel}"
