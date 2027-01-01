# SPDX-License-Identifier: Apache-2.0
"""Unit and hostile-input tests for brokered safo-ssh (#1377)."""

from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import tomllib
from pathlib import Path
from typing import Any

import pytest

from safo import ssh_runner
from safo.approvalbroker import leases
from safo.approvalbroker.client import ApprovalBrokerClient
from safo.errors import ConfigError

ROOT = Path(__file__).parent.parent
MODE_0600 = stat.S_IRUSR | stat.S_IWUSR
MODE_0644 = stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH
MODE_0640 = stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP
MODE_0700 = stat.S_IRWXU


class FakeTTY(io.StringIO):
    def isatty(self) -> bool:
        return True


def _make_private_file(path: Path, content: str = "dummy\n", mode: int = MODE_0600) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True, mode=MODE_0700)
    os.chmod(path.parent, MODE_0700)
    path.write_text(content, encoding="utf-8")
    os.chmod(path, mode)
    return path


def _write_inventory(
    tmp_path: Path,
    *,
    alias: str = "lab-node",
    host: str = "198.51.100.10",
    user: str = "safo-diag",
    port: int = 22,
    key_mode: str = "local-ed25519",
    access_mode: str = "read-only",
    data_class: str = "private",
    key_file: Path | None = None,
    known_hosts_file: Path | None = None,
) -> tuple[Path, Path, Path]:
    cfg_dir = tmp_path / "cfg"
    cfg_dir.mkdir(parents=True, exist_ok=True, mode=MODE_0700)
    os.chmod(cfg_dir, MODE_0700)
    key_path = key_file or _make_private_file(tmp_path / "keys" / f"{alias}.ed25519", "KEYDATA\n")
    kh_path = known_hosts_file or _make_private_file(
        tmp_path / "keys" / "known_hosts", "198.51.100.10 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA\n"
    )
    config_path = cfg_dir / "ssh-targets.yaml"
    ssh_runner.save_inventory(
        config_path,
        {
            alias: ssh_runner.TargetConfig(
                alias=alias,
                host=host,
                user=user,
                port=port,
                key_mode=key_mode,
                key_path=key_path,
                known_hosts_path=kh_path,
                access_mode=access_mode,
                data_class=data_class,
            )
        },
    )
    audit_path = tmp_path / "state" / "ssh-audit.jsonl"
    return config_path, audit_path, key_path


def test_pyproject_wires_safo_ssh_entrypoint() -> None:
    meta = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert meta["project"]["scripts"]["safo-ssh"] == "safo.ssh_runner:run_cli"


@pytest.mark.parametrize("alias", ["a", "lab-box", "node_01", "x" * 32])
def test_validate_alias_accepts_valid(alias: str) -> None:
    assert ssh_runner.validate_alias(alias) == alias


@pytest.mark.parametrize(
    "bad_alias",
    [
        "",
        "-leading-dash",
        "UpperCase",
        "has space",
        "semi;colon",
        "../escape",
        "a" * 33,
        "$(whoami)",
        "host.with.dot",
    ],
)
def test_validate_alias_rejects_hostile(bad_alias: str) -> None:
    with pytest.raises(ssh_runner.SshRunnerError):
        ssh_runner.validate_alias(bad_alias)


def test_config_rejects_group_or_world_readable_and_symlinks(tmp_path: Path) -> None:
    config_path, _, _ = _write_inventory(tmp_path)
    loaded = ssh_runner.load_inventory(config_path)
    assert "lab-node" in loaded
    assert loaded["lab-node"].access_mode == "read-only"
    assert loaded["lab-node"].data_class == "private"

    os.chmod(config_path, MODE_0644)
    with pytest.raises(ssh_runner.SshRunnerError, match="owner-only"):
        ssh_runner.load_inventory(config_path)

    os.chmod(config_path, MODE_0640)
    with pytest.raises(ssh_runner.SshRunnerError, match="owner-only"):
        ssh_runner.load_inventory(config_path)

    os.chmod(config_path, MODE_0600)
    link = tmp_path / "cfg" / "link.yaml"
    link.symlink_to(config_path)
    with pytest.raises(ConfigError):
        ssh_runner.load_inventory(link)


def test_config_rejects_git_repo_outside_temp_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    cfg = _make_private_file(repo / "ssh-targets.yaml", "targets: {}\n")
    monkeypatch.setattr(ssh_runner, "_is_in_temp_dir", lambda _p: False)
    with pytest.raises(ssh_runner.SshRunnerError, match="git repository"):
        ssh_runner.load_inventory(cfg)


def test_init_yubikey_sk_emits_presence_prompt_and_runs_ssh_keygen(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    config_path = tmp_path / "cfg" / "ssh-targets.yaml"
    audit_path = tmp_path / "state" / "ssh-audit.jsonl"
    known_hosts = tmp_path / "keys" / "known_hosts"
    key_path = tmp_path / "keys" / "homelab-ro.ed25519_sk"

    seen: list[tuple[list[str], str]] = []
    err = io.StringIO()
    out = io.StringIO()

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        assert kwargs.get("shell") is False
        seen.append((cmd, err.getvalue()))
        _make_private_file(key_path, "PRIVATE_SK_HANDLE\n")
        (Path(f"{key_path}.pub")).write_text("sk-ssh-ed25519@openssh.com AAAATEST safo-homelab-ro\n", encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(ssh_runner, "_resolve_system_binary", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(subprocess, "run", fake_run)

    rc = ssh_runner.run_cli(
        [
            "--config",
            str(config_path),
            "--audit-log",
            str(audit_path),
            "init",
            "homelab-ro",
            "--host",
            "198.51.100.42",
            "--key-mode",
            "yubikey-sk",
            "--key-path",
            str(key_path),
            "--known-hosts",
            str(known_hosts),
            "--resident",
        ],
        out=out,
        err=err,
        stdin=FakeTTY(),
    )

    assert rc == 0
    assert len(seen) == 1
    cmd, err_before = seen[0]
    assert ssh_runner.YUBIKEY_PRESENCE_MSG in err_before
    assert cmd[:6] == ["/usr/bin/ssh-keygen", "-t", "ed25519-sk", "-O", "verify-required", "-O"]
    assert "application=ssh:safo-homelab-ro" in cmd
    assert "resident" in cmd
    assert "-f" in cmd and str(key_path) in cmd

    output = out.getvalue()
    assert "198.51.100.42" not in output  # Never leak real host into setup instructions
    assert "ssh -t host" in output
    assert "safo-diag" in output
    assert "systemd-journal,adm" in output
    assert 'command="/usr/local/libexec/safo-ro-dispatch"' in output
    assert "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub" in output
    assert "mktemp" in output
    assert "/tmp/safo-hostkey.pub" not in output
    assert "ssh-keyscan -t ed25519 host >>" not in output
    assert "safo-ssh test homelab-ro" in output
    assert "userdel -r safo-diag" in output
    assert stat.S_IMODE(config_path.stat().st_mode) == MODE_0600


def test_init_yubikey_sk_fails_fast_when_non_interactive(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    called = False

    def fail_run(*_args: Any, **_kwargs: Any) -> Any:
        nonlocal called
        called = True
        raise AssertionError("ssh-keygen should not run in non-interactive yubikey-sk mode")

    monkeypatch.setattr(subprocess, "run", fail_run)
    err = io.StringIO()
    rc = ssh_runner.run_cli(
        [
            "--config",
            str(tmp_path / "cfg" / "ssh-targets.yaml"),
            "--audit-log",
            str(tmp_path / "state" / "ssh-audit.jsonl"),
            "init",
            "yk-node",
            "--host",
            "198.51.100.42",
            "--key-mode",
            "yubikey-sk",
            "--non-interactive",
        ],
        out=io.StringIO(),
        err=err,
        stdin=io.StringIO(""),
    )
    assert rc == 2
    assert not called
    assert "interactive TTY" in err.getvalue()


def test_init_local_ed25519_and_explicit_local_validation(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    config_path = tmp_path / "cfg" / "ssh-targets.yaml"
    audit_path = tmp_path / "state" / "ssh-audit.jsonl"
    key_path = tmp_path / "keys" / "local-box.ed25519"
    kh_path = tmp_path / "keys" / "known_hosts"

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        assert kwargs.get("shell") is False
        assert cmd[:3] == ["/usr/bin/ssh-keygen", "-t", "ed25519"]
        assert "-N" in cmd
        _make_private_file(key_path, "LOCAL_KEY\n", mode=MODE_0644)
        (Path(f"{key_path}.pub")).write_text("ssh-ed25519 AAAALOCAL safo-local-box\n", encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(ssh_runner, "_resolve_system_binary", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(subprocess, "run", fake_run)
    rc = ssh_runner.run_cli(
        [
            "--config",
            str(config_path),
            "--audit-log",
            str(audit_path),
            "init",
            "local-box",
            "--host",
            "198.51.100.55",
            "--key-mode",
            "local-ed25519",
            "--key-path",
            str(key_path),
            "--known-hosts",
            str(kh_path),
            "--non-interactive",
        ],
        out=io.StringIO(),
        err=io.StringIO(),
        stdin=io.StringIO(""),
    )
    assert rc == 0
    assert stat.S_IMODE(key_path.stat().st_mode) == MODE_0600

    # explicit-local rejects default ~/.ssh/id_* auto-discovery
    default_id = _make_private_file(tmp_path / ".ssh" / "id_ed25519", "DEFAULT_ID\n")
    err = io.StringIO()
    rc_default = ssh_runner.run_cli(
        [
            "--config",
            str(config_path),
            "--audit-log",
            str(audit_path),
            "init",
            "bad-default",
            "--host",
            "198.51.100.56",
            "--key-mode",
            "explicit-local",
            "--key-path",
            str(default_id),
            "--non-interactive",
        ],
        out=io.StringIO(),
        err=err,
        stdin=io.StringIO(""),
    )
    assert rc_default == 2
    assert "~/.ssh/id_*" in err.getvalue()

    # explicit-local rejects 0644 and symlink keys
    loose_key = _make_private_file(tmp_path / "keys" / "loose.ed25519", "LOOSE\n", mode=MODE_0644)
    rc_loose = ssh_runner.run_cli(
        [
            "--config",
            str(config_path),
            "--audit-log",
            str(audit_path),
            "init",
            "bad-loose",
            "--host",
            "198.51.100.56",
            "--key-mode",
            "explicit-local",
            "--key-path",
            str(loose_key),
            "--non-interactive",
        ],
        out=io.StringIO(),
        err=io.StringIO(),
        stdin=io.StringIO(""),
    )
    assert rc_loose == 2

    sym_key = tmp_path / "keys" / "sym.ed25519"
    sym_key.symlink_to(key_path)
    rc_sym = ssh_runner.run_cli(
        [
            "--config",
            str(config_path),
            "--audit-log",
            str(audit_path),
            "init",
            "bad-sym",
            "--host",
            "198.51.100.56",
            "--key-mode",
            "explicit-local",
            "--key-path",
            str(sym_key),
            "--non-interactive",
        ],
        out=io.StringIO(),
        err=io.StringIO(),
        stdin=io.StringIO(""),
    )
    assert rc_sym == 2


def test_ssh_invocation_strips_agent_and_enforces_hardened_flags(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    config_path, audit_path, key_path = _write_inventory(tmp_path)
    captured: dict[str, Any] = {}

    def fake_bounded(
        cmd: list[str], *, env: dict[str, str], timeout: int, max_bytes: int = ssh_runner.MAX_OUTPUT_CHARS
    ) -> tuple[int, str, str]:
        captured["cmd"] = cmd
        captured["env"] = env
        captured["timeout"] = timeout
        captured["max_bytes"] = max_bytes
        return 0, "12:00:00 up 1 day\n", ""

    monkeypatch.setattr(ssh_runner, "_resolve_system_binary", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(ssh_runner, "_run_bounded_subprocess", fake_bounded)
    out = io.StringIO()
    err = io.StringIO()
    rc = ssh_runner.run_cli(
        ["--config", str(config_path), "--audit-log", str(audit_path), "test", "lab-node", "--non-interactive"],
        out=out,
        err=err,
        env={
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "SSH_AUTH_SOCK": "/tmp/agent.sock",
            "SSH_AGENT_PID": "9999",
            "SSH_ASKPASS": "/bin/false",
            "DISPLAY": ":0",
        },
    )
    assert rc == 0
    sub_env = captured["env"]
    assert "SSH_AUTH_SOCK" not in sub_env
    assert "SSH_AGENT_PID" not in sub_env
    assert "SSH_ASKPASS" not in sub_env
    assert "DISPLAY" not in sub_env
    cmd = captured["cmd"]
    assert cmd[0] == "/usr/bin/ssh"
    assert cmd[1:3] == ["-F", "/dev/null"]
    assert "-i" in cmd and str(key_path) in cmd
    assert "IdentitiesOnly=yes" in cmd
    assert "StrictHostKeyChecking=yes" in cmd
    assert "ForwardAgent=no" in cmd
    assert "ForwardX11=no" in cmd
    assert "ClearAllForwardings=yes" in cmd
    assert "ConnectTimeout=10" in cmd
    assert "BatchMode=yes" in cmd
    assert any(arg.startswith("UserKnownHostsFile=") for arg in cmd)
    assert "data_class=private" in err.getvalue()
    assert "llm-local" in err.getvalue()


def test_yubikey_diag_fails_fast_without_tty_and_prompts_with_tty(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    config_path, audit_path, _ = _write_inventory(tmp_path, key_mode="yubikey-sk")
    err_non_tty = io.StringIO()
    rc_non_tty = ssh_runner.run_cli(
        ["--config", str(config_path), "--audit-log", str(audit_path), "diag", "lab-node", "uptime"],
        out=io.StringIO(),
        err=err_non_tty,
        stdin=io.StringIO(""),
    )
    assert rc_non_tty == 2
    assert "interactive TTY" in err_non_tty.getvalue()

    err_tty = io.StringIO()
    seen_before = ""

    def fake_bounded(cmd: list[str], **_kwargs: Any) -> tuple[int, str, str]:
        nonlocal seen_before
        seen_before = err_tty.getvalue()
        assert "BatchMode=no" in cmd
        return 0, "up 5 days\n", ""

    monkeypatch.setattr(ssh_runner, "_resolve_system_binary", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(ssh_runner, "_run_bounded_subprocess", fake_bounded)
    rc_tty = ssh_runner.run_cli(
        ["--config", str(config_path), "--audit-log", str(audit_path), "diag", "lab-node", "uptime"],
        out=io.StringIO(),
        err=err_tty,
        stdin=FakeTTY(),
    )
    assert rc_tty == 0
    assert ssh_runner.YUBIKEY_PRESENCE_MSG in seen_before


@pytest.mark.parametrize(
    ("probe", "unit", "lines", "expected"),
    [
        ("uptime", None, 50, "uptime"),
        ("disk", None, 50, "df -h"),
        ("memory", None, 50, "free -h"),
        ("sockets", None, 50, "ss -tulnp"),
        ("twingate-status", None, 50, "twingate status"),
        ("routes", None, 50, "ip route show"),
        ("dns", None, 50, "resolvectl status"),
        ("service-status", "twingate.service", 50, "systemctl status --no-pager -- twingate.service"),
        ("journal", "docker@1.service", 120, "journalctl -u docker@1.service -n 120 --no-pager"),
    ],
)
def test_diag_allowlist_commands(probe: str, unit: str | None, lines: int, expected: str) -> None:
    assert ssh_runner.build_diag_command(probe, unit, lines=lines) == expected


@pytest.mark.parametrize(
    ("probe", "unit", "lines"),
    [
        ("shell-escape", None, 50),
        ("service-status", None, 50),
        ("service-status", "ssh;id", 50),
        ("service-status", "$(whoami)", 50),
        ("service-status", "--all", 50),
        ("journal", "ssh.service", 0),
        ("journal", "ssh.service", 501),
        ("uptime", "extra-arg", 50),
    ],
)
def test_diag_rejects_hostile_probes_units_and_bounds(probe: str, unit: str | None, lines: int) -> None:
    with pytest.raises(ssh_runner.SshRunnerError):
        ssh_runner.build_diag_command(probe, unit, lines=lines)


def test_exec_denied_on_read_only_target(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    config_path, audit_path, _ = _write_inventory(tmp_path, access_mode="read-only")

    def must_not_run(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("ssh must never run on a read-only target")

    monkeypatch.setattr(subprocess, "run", must_not_run)
    err = io.StringIO()
    rc = ssh_runner.run_cli(
        [
            "--config",
            str(config_path),
            "--audit-log",
            str(audit_path),
            "exec",
            "lab-node",
            "--issue",
            "ChiefGyk3D/scrum-around-and-find-out#1377",
            "--",
            "systemctl",
            "restart",
            "twingate",
        ],
        out=io.StringIO(),
        err=err,
    )
    assert rc == 2
    assert "read-only" in err.getvalue()
    assert "pack-linux-platform" in err.getvalue()
    assert "ssh -t host 'sudo ...'" in err.getvalue()


@pytest.mark.parametrize(
    "blocked_cmd",
    [
        ["docker", "ps"],
        ["/usr/bin/docker", "ps"],
        ["env", "/usr/bin/docker", "ps"],
        ["env", "FOO=1", "/usr/bin/docker", "ps"],
        ["env", "-S", "/bin/sh -c", "rm -rf /etc", "true"],
        ["sudo", "-u", "root", "/usr/bin/docker", "ps"],
        ["timeout", "10", "/usr/bin/docker", "ps"],
        ["bash", "-c", "docker ps"],
        ["/bin/sh", "-c", "id"],
        ["python3", "-c", "import os; print(os.getuid())"],
        ["python3.13", "-c", "print(1)"],
        ["sudo", "usermod", "-aG", "docker", "safo-diag"],
        ["cat", "/var/run/docker.sock"],
        ["rm", "-rf", "/"],
        ["rm", "-rf", "--", "/"],
        ["rm", "-r", "-f", "--", "/"],
        ["rm", "--recursive", "--force", "--", "/etc"],
        ["rm", "-rf", "/*"],
        ["rm", "--no-preserve-root", "-rf", "/tmp/x"],
        ["reboot"],
        ["/sbin/reboot"],
        ["shutdown", "-h", "now"],
        ["systemctl", "reboot"],
        ["systemctl", "rescue"],
        ["systemctl", "restart", "systemd-reboot.service"],
        ["systemctl", "restart", "systemd-poweroff.service"],
        ["systemctl", "restart", "sshd.service"],
        ["systemctl", "restart", "docker.service"],
        ["service", "docker", "restart"],
        ["logrotate", "-f", "/etc/logrotate.d/../passwd"],
        ["apt-get", "upgrade"],
        ["iptables", "-F"],
        ["ufw", "disable"],
        ["mkfs.ext4", "/dev/sda1"],
        ["dd", "if=/dev/zero", "of=/dev/sda"],
        ["unlisted-cmd", "--flag"],
        ["echo", "ok;id"],
        ["echo", "$(whoami)"],
        ["echo", "a|b"],
    ],
)
def test_exec_hard_blocks_docker_and_destructive_commands(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, blocked_cmd: list[str]
) -> None:
    config_path, audit_path, _ = _write_inventory(tmp_path, access_mode="lease-gated-write")

    def must_not_authorize(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("broker should not be called for hard-blocked commands")

    monkeypatch.setattr(ApprovalBrokerClient, "authorize_brokered_action", must_not_authorize)
    err = io.StringIO()
    rc = ssh_runner.run_cli(
        [
            "--config",
            str(config_path),
            "--audit-log",
            str(audit_path),
            "exec",
            "lab-node",
            "--issue",
            "ChiefGyk3D/scrum-around-and-find-out#1377",
            "--lease-id",
            "a" * 32,
            "--",
            *blocked_cmd,
        ],
        out=io.StringIO(),
        err=err,
    )
    assert rc == 2
    assert "hard-blocked" in err.getvalue()


def test_exec_lease_gated_write_verifies_lease_and_runs_ssh(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    config_path, audit_path, _ = _write_inventory(tmp_path, access_mode="lease-gated-write")
    lease_id = "b" * 32
    issue = "ChiefGyk3D/scrum-around-and-find-out#1377"
    authorized: list[tuple[str, str, str, str]] = []

    def fake_auth(_self: Any, scope: str, req_issue: str, cost: str, *, lease_id: str) -> dict[str, Any]:
        authorized.append((scope, req_issue, cost, lease_id))
        return {
            "lease_id": lease_id,
            "scope": [scope],
            "issues": [req_issue],
            "revoked_at": None,
        }

    def fake_bounded(_cmd: list[str], **_kwargs: Any) -> tuple[int, str, str]:
        return 0, "restarted\n", ""

    monkeypatch.setattr(ssh_runner, "_resolve_system_binary", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(ApprovalBrokerClient, "authorize_brokered_action", fake_auth)
    monkeypatch.setattr(ssh_runner, "_run_bounded_subprocess", fake_bounded)

    out = io.StringIO()
    rc = ssh_runner.run_cli(
        [
            "--config",
            str(config_path),
            "--audit-log",
            str(audit_path),
            "exec",
            "lab-node",
            "--issue",
            issue,
            "--lease-id",
            lease_id,
            "--",
            "systemctl",
            "restart",
            "example.service",
        ],
        out=out,
        err=io.StringIO(),
    )
    assert rc == 0
    assert authorized == [("ssh-write:lab-node", issue, "0", lease_id)]
    assert "restarted" in out.getvalue()

    # Verify all closed-allowlist maintenance command shapes are accepted
    for allowed_cmd in (
        ["systemctl", "status", "example.service"],
        ["systemctl", "reload", "nginx.service"],
        ["systemctl", "restart", "example.service"],
        ["service", "nginx", "reload"],
        ["journalctl", "--vacuum-time=7d"],
        ["journalctl", "--vacuum-size=500M"],
        ["apt-get", "update"],
        ["logrotate", "-f", "/etc/logrotate.d/rsyslog"],
        ["twingate", "status"],
    ):
        assert ssh_runner.check_blocked_exec_command(allowed_cmd) is None, allowed_cmd

    # Broker denial fails closed
    def fake_deny(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise leases.LeaseError("lease expired")

    monkeypatch.setattr(ApprovalBrokerClient, "authorize_brokered_action", fake_deny)
    err = io.StringIO()
    rc_denied = ssh_runner.run_cli(
        [
            "--config",
            str(config_path),
            "--audit-log",
            str(audit_path),
            "exec",
            "lab-node",
            "--issue",
            issue,
            "--lease-id",
            lease_id,
            "--",
            "systemctl",
            "reload",
            "nginx",
        ],
        out=io.StringIO(),
        err=err,
    )
    assert rc_denied == 2
    assert "lease verification failed" in err.getvalue()


def test_leases_module_accepts_ssh_write_scope_and_rejects_bad_aliases() -> None:
    assert leases.is_allowed_lease_scope("ssh-write:lab-node")
    assert leases.is_allowed_lease_scope("branch-push")
    assert not leases.is_allowed_lease_scope("ssh-write:*")
    assert not leases.is_allowed_lease_scope("ssh-write:BAD_UPPER")
    assert not leases.is_allowed_lease_scope("ssh-write:../escape")
    assert not leases.is_allowed_lease_scope("merge")
    leases._scope("ssh-write:lab-node")
    with pytest.raises(leases.LeaseError):
        leases._scope("ssh-write:*")
    with pytest.raises(leases.LeaseError):
        leases._scope("ssh-write:BAD_UPPER")
    with pytest.raises(leases.LeaseError):
        leases._scope("ssh-write:../escape")


def test_output_secret_redaction_and_metadata_only_audit_log(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    config_path, audit_path, _ = _write_inventory(tmp_path)
    secret_token = "".join(["gh", "p_", "1234567890", "abcdefghij", "klmnopQRSTUV"])
    fake_pin = "".join(["FIDO2-", "PIN-", "998877"])

    def fake_bounded(_cmd: list[str], **_kwargs: Any) -> tuple[int, str, str]:
        return (
            0,
            f"token={secret_token}\nstatus=ok\n",
            f"Authorization: Bearer {secret_token}\n",
        )

    monkeypatch.setattr(ssh_runner, "_resolve_system_binary", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(ssh_runner, "_run_bounded_subprocess", fake_bounded)
    out = io.StringIO()
    err = io.StringIO()
    rc = ssh_runner.run_cli(
        ["--config", str(config_path), "--audit-log", str(audit_path), "diag", "lab-node", "uptime"],
        out=out,
        err=err,
    )
    assert rc == 0
    assert secret_token not in out.getvalue()
    assert secret_token not in err.getvalue()
    assert "[REDACTED:" in out.getvalue()
    assert "[REDACTED:" in err.getvalue()

    assert stat.S_IMODE(audit_path.stat().st_mode) == MODE_0600
    raw_audit = audit_path.read_text(encoding="utf-8")
    assert secret_token not in raw_audit
    assert fake_pin not in raw_audit
    assert "status=ok" not in raw_audit
    lines = [json.loads(line) for line in raw_audit.splitlines() if line.strip()]
    assert len(lines) == 1
    entry = lines[0]
    assert set(entry.keys()) == {"timestamp", "alias", "action", "probe", "exit_code", "key_mode", "issue"}
    assert entry["alias"] == "lab-node"
    assert entry["action"] == "diag"
    assert entry["probe"] == "uptime"
    assert entry["exit_code"] == 0
    assert entry["key_mode"] == "local-ed25519"
    assert entry["issue"] is None


@pytest.mark.parametrize(
    "bad_suffix",
    [
        "key with space.ed25519",
        "key\twith\ttab.ed25519",
        "key\nnewline.ed25519",
    ],
)
def test_paths_with_whitespace_or_control_chars_rejected_on_save_load_and_argv(tmp_path: Path, bad_suffix: str) -> None:
    cfg_path = tmp_path / "cfg" / "ssh-targets.yaml"
    kh_path = _make_private_file(tmp_path / "keys" / "known_hosts", "host ssh-ed25519 AAAA\n")
    bad_key = tmp_path / "keys" / bad_suffix
    target = ssh_runner.TargetConfig(
        alias="ws-node",
        host="198.51.100.10",
        user="safo-diag",
        port=22,
        key_mode="explicit-local",
        key_path=bad_key,
        known_hosts_path=kh_path,
    )
    with pytest.raises(ssh_runner.SshRunnerError, match="whitespace or control"):
        ssh_runner.build_ssh_argv(target, "uptime", batch_mode=True)
    with pytest.raises(ssh_runner.SshRunnerError, match="whitespace or control"):
        ssh_runner.save_inventory(cfg_path, {"ws-node": target})

    # Also reject on inventory load when written directly to YAML
    cfg_path.parent.mkdir(parents=True, exist_ok=True, mode=MODE_0700)
    os.chmod(cfg_path.parent, MODE_0700)
    raw_yaml = (
        "targets:\n"
        "  ws-node:\n"
        "    host: 198.51.100.10\n"
        "    user: safo-diag\n"
        "    port: 22\n"
        "    key_mode: explicit-local\n"
        f"    key_path: {json.dumps(str(bad_key))}\n"
        f"    known_hosts_path: {json.dumps(str(kh_path))}\n"
    )
    cfg_path.write_text(raw_yaml, encoding="utf-8")
    os.chmod(cfg_path, MODE_0600)
    with pytest.raises(ssh_runner.SshRunnerError, match="whitespace or control"):
        ssh_runner.load_inventory(cfg_path)

    # Also reject on init/save
    err = io.StringIO()
    rc = ssh_runner.run_cli(
        [
            "--config",
            str(tmp_path / "cfg2" / "ssh-targets.yaml"),
            "--audit-log",
            str(tmp_path / "state" / "ssh-audit.jsonl"),
            "init",
            "ws-node",
            "--host",
            "198.51.100.10",
            "--key-mode",
            "explicit-local",
            "--key-path",
            str(bad_key),
            "--known-hosts",
            str(kh_path),
            "--non-interactive",
        ],
        out=io.StringIO(),
        err=err,
        stdin=io.StringIO(""),
    )
    assert rc == 2
    assert "whitespace or control" in err.getvalue()


def test_paths_with_shell_metacharacters_rejected(tmp_path: Path) -> None:
    bad_kh = tmp_path / "keys" / "known_hosts;id"
    with pytest.raises(ssh_runner.SshRunnerError, match="shell metacharacters"):
        ssh_runner._reject_parent_traversal(bad_kh, "known_hosts_path")


def test_empty_known_hosts_fails_closed_before_ssh(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    empty_kh = _make_private_file(tmp_path / "keys" / "known_hosts", "# empty\n")
    config_path, audit_path, _ = _write_inventory(tmp_path, known_hosts_file=empty_kh)

    def must_not_run(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("ssh must not run when known_hosts is empty")

    monkeypatch.setattr(ssh_runner, "_run_bounded_subprocess", must_not_run)
    err = io.StringIO()
    rc = ssh_runner.run_cli(
        ["--config", str(config_path), "--audit-log", str(audit_path), "test", "lab-node", "--non-interactive"],
        out=io.StringIO(),
        err=err,
    )
    assert rc == 2
    assert "no pinned host key entries" in err.getvalue()


def test_ssh_keygen_timeout_and_missing_binary_fail_closed_with_audit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    config_path = tmp_path / "cfg" / "ssh-targets.yaml"
    audit_path = tmp_path / "state" / "ssh-audit.jsonl"
    key_path = tmp_path / "keys" / "timeout-box.ed25519"

    def raise_timeout(*_args: Any, **_kwargs: Any) -> Any:
        raise subprocess.TimeoutExpired(cmd=["/usr/bin/ssh-keygen"], timeout=120)

    monkeypatch.setattr(ssh_runner, "_resolve_system_binary", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(subprocess, "run", raise_timeout)
    err = io.StringIO()
    rc = ssh_runner.run_cli(
        [
            "--config",
            str(config_path),
            "--audit-log",
            str(audit_path),
            "init",
            "timeout-box",
            "--host",
            "198.51.100.55",
            "--key-mode",
            "local-ed25519",
            "--key-path",
            str(key_path),
            "--non-interactive",
        ],
        out=io.StringIO(),
        err=err,
    )
    assert rc == 2
    assert "timed out" in err.getvalue()
    entries = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert entries[-1]["exit_code"] == 124


def test_bounded_subprocess_caps_output_memory() -> None:
    import sys

    rc, out_text, err_text = ssh_runner._run_bounded_subprocess(
        [sys.executable, "-c", "print('A' * 5000)"],
        env=dict(os.environ),
        timeout=10,
        max_bytes=128,
    )
    assert rc == 0
    assert len(out_text) == 128
    assert err_text == ""


def test_test_timeout_triggers_local_twingate_diagnostic(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    config_path, audit_path, _ = _write_inventory(tmp_path)
    calls: list[list[str]] = []

    def fake_bounded(cmd: list[str], **_kwargs: Any) -> tuple[int, str, str]:
        calls.append(list(cmd))
        if cmd[0].endswith("/ssh"):
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=5)
        return 0, "online\n", ""

    monkeypatch.setattr(ssh_runner, "_resolve_system_binary", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(ssh_runner, "_run_bounded_subprocess", fake_bounded)
    err = io.StringIO()
    rc = ssh_runner.run_cli(
        [
            "--config",
            str(config_path),
            "--audit-log",
            str(audit_path),
            "test",
            "lab-node",
            "--timeout",
            "5",
            "--non-interactive",
        ],
        out=io.StringIO(),
        err=err,
    )
    assert rc == 124
    assert any(c == ["/usr/bin/twingate", "status"] for c in calls)
    assert "timeout diagnostic" in err.getvalue()
