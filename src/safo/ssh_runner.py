# SPDX-License-Identifier: Apache-2.0
"""Brokered safo-ssh troubleshooting runner and onboarding wizard (#1377).

CIA-first, fail-closed SSH runner for homelab and infrastructure diagnostics:
- Local-only target inventory (`~/.config/safo/ssh-targets.yaml`, mode 0600, trust-checked).
- Explicit key onboarding for both YubiKey FIDO2 (`ed25519-sk`, recommended) and dedicated/explicit local keys.
- Never uses a shell, never forwards or inherits `SSH_AUTH_SOCK`, always pins `IdentitiesOnly=yes` and
  `StrictHostKeyChecking=yes` with an explicit `UserKnownHostsFile`.
- Read-only diagnostics (`safo-ssh diag`) use a closed allowlist of safe probes with strict unit/lines validation.
- Output is scrubbed through `safo.stdout_dlp` and annotated when `data_class` is `private` or `sensitive`.
- State-changing commands (`safo-ssh exec`) are refused on `read-only` targets and require a verified task-scoped
  YubiKey lease (`ssh-write:<alias>`) plus a hard destructive/docker blocklist on `lease-gated-write` targets.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import json
import os
import re
import secrets
import shlex
import stat
import subprocess
import sys
import tempfile
import threading
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any, TextIO

import yaml

from safo import stdout_dlp, trust
from safo.approvalbroker.client import ApprovalBrokerClient
from safo.approvalbroker.leases import LeaseError
from safo.errors import ConfigError
from safo.schema import _safe_load

MODE_PRIVATE_DIR = stat.S_IRWXU
MODE_PRIVATE_FILE = stat.S_IRUSR | stat.S_IWUSR
GROUP_OR_OTHER_BITS = stat.S_IRWXG | stat.S_IRWXO

ALIAS_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$")
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
UNIT_RE = re.compile(r"^[A-Za-z0-9@._:-]{1,128}$")
ISSUE_RE = re.compile(r"^[A-Za-z0-9](?:-?[A-Za-z0-9]){0,38}/(?!\.{1,2}#)[A-Za-z0-9_.-]{1,100}#[1-9][0-9]{0,17}$")
LEASE_ID_RE = re.compile(r"^[0-9a-f]{32}$")

KEY_MODES = frozenset({"yubikey-sk", "local-ed25519", "explicit-local"})
ACCESS_MODES = frozenset({"read-only", "lease-gated-write"})
DATA_CLASSES = frozenset({"public", "internal", "private", "sensitive"})
DIAG_PROBES = frozenset(
    {
        "uptime",
        "disk",
        "memory",
        "sockets",
        "service-status",
        "journal",
        "twingate-status",
        "routes",
        "dns",
    }
)

MAX_CONFIG_BYTES = 128 * 1024
DEFAULT_SSH_TIMEOUT = 30
MAX_SSH_TIMEOUT = 120
DEFAULT_JOURNAL_LINES = 50
MAX_JOURNAL_LINES = 500
MAX_OUTPUT_CHARS = 256 * 1024

YUBIKEY_PRESENCE_MSG = (
    "YubiKey presence required: insert your YubiKey, enter your FIDO2 PIN if prompted, "
    "and touch the key to confirm presence."
)

_STRIPPED_SSH_ENV_KEYS = (
    "SSH_AUTH_SOCK",
    "SSH_AGENT_PID",
    "SSH_ASKPASS",
    "SSH_ASKPASS_REQUIRE",
    "DISPLAY",
)

_TARGET_KEYS = frozenset(
    {
        "host",
        "user",
        "port",
        "key_mode",
        "key_path",
        "known_hosts_path",
        "access_mode",
        "data_class",
    }
)

_SHELL_META_CHARS = frozenset(";|&`<>")
_PATH_META_CHARS = frozenset(";|&`<>()$'\"\\")
_TRUSTED_BIN_DIRS = ("/usr/bin", "/bin", "/usr/local/bin")
_TWINGATE_TIMEOUT = 5
_ALLOWED_SERVICE_ACTIONS = frozenset({"status", "reload", "restart"})
_BLOCKED_UNIT_TOKENS = (
    "reboot",
    "poweroff",
    "halt",
    "shutdown",
    "kexec",
    "rescue",
    "emergency",
    "docker",
    "containerd",
    "sshd",
)
_VACUUM_TIME_RE = re.compile(r"^--vacuum-time=[1-9][0-9]{0,5}[smhdw]$")
_VACUUM_SIZE_RE = re.compile(r"^--vacuum-size=[1-9][0-9]{0,5}[KMG]$")
_LOGROTATE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class SshRunnerError(ConfigError):
    """Fail-closed error safe to print to stderr."""


@dataclass(frozen=True)
class TargetConfig:
    alias: str
    host: str
    user: str
    port: int
    key_mode: str
    key_path: Path
    known_hosts_path: Path
    access_mode: str = "read-only"
    data_class: str = "private"


def default_config_path() -> Path:
    return Path.home() / ".config" / "safo" / "ssh-targets.yaml"


def default_keys_dir() -> Path:
    return Path.home() / ".local" / "share" / "safo-dev" / "ssh"


def default_known_hosts_path() -> Path:
    return default_keys_dir() / "known_hosts"


def default_audit_log_path() -> Path:
    return Path.home() / ".local" / "state" / "safo" / "ssh-audit.jsonl"


def _reject_whitespace_and_control(raw: str, label: str) -> str:
    if not isinstance(raw, str) or not raw:
        raise SshRunnerError(f"{label} must be a non-empty string")
    for ch in raw:
        if ch.isspace() or ord(ch) < 32 or ord(ch) == 127 or unicodedata.category(ch) in {"Cc", "Cf"}:
            raise SshRunnerError(f"{label} cannot contain whitespace or control characters")
    return raw


def validate_alias(alias: str) -> str:
    if not isinstance(alias, str) or not ALIAS_RE.fullmatch(alias):
        raise SshRunnerError("invalid target alias: must match [a-z0-9][a-z0-9_-]{0,31}")
    return alias


def validate_host(host: Any) -> str:
    if not isinstance(host, str):
        raise SshRunnerError("invalid target host")
    _reject_whitespace_and_control(host, "host")
    if not HOST_RE.fullmatch(host) or host.startswith("-"):
        raise SshRunnerError("invalid target host")
    return host


def validate_user(user: Any) -> str:
    if not isinstance(user, str):
        raise SshRunnerError("invalid target user")
    _reject_whitespace_and_control(user, "user")
    if not USER_RE.fullmatch(user):
        raise SshRunnerError("invalid target user")
    return user


def validate_port(port: Any) -> int:
    if type(port) is not int or not 1 <= port <= 65535:
        raise SshRunnerError("invalid target port: expected integer 1..65535")
    return port


def validate_unit(unit: str) -> str:
    if not isinstance(unit, str) or not UNIT_RE.fullmatch(unit) or unit.startswith("-"):
        raise SshRunnerError("invalid systemd unit name")
    return unit


def validate_issue(issue: str) -> str:
    if not isinstance(issue, str) or not ISSUE_RE.fullmatch(issue):
        raise SshRunnerError("invalid issue reference: expected OWNER/REPO#N")
    return issue


def validate_lease_id(lease_id: str | None) -> str:
    if not isinstance(lease_id, str) or not LEASE_ID_RE.fullmatch(lease_id):
        raise SshRunnerError("invalid or missing --lease-id: expected 32 lowercase hex characters")
    return lease_id


def _is_in_temp_dir(path: Path) -> bool:
    try:
        resolved = path.absolute()
        temp_root = Path(tempfile.gettempdir()).resolve()
        return resolved.is_relative_to(temp_root) or path.resolve(strict=False).is_relative_to(temp_root)
    except OSError:
        return False


def _is_inside_git_repo(path: Path) -> bool:
    current = path.absolute().parent
    for candidate in (current, *current.parents):
        try:
            if (candidate / ".git").exists():
                return True
        except OSError:
            continue
    return False


def _reject_parent_traversal(path: Path, label: str) -> Path:
    raw = os.fspath(path)
    _reject_whitespace_and_control(raw, label)
    if any(ch in _PATH_META_CHARS for ch in raw):
        raise SshRunnerError(f"{label} path cannot contain shell metacharacters")
    if ".." in path.parts:
        raise SshRunnerError(f"{label} path cannot contain parent traversal ('..')")
    expanded = path.expanduser()
    expanded_raw = os.fspath(expanded)
    _reject_whitespace_and_control(expanded_raw, label)
    if any(ch in _PATH_META_CHARS for ch in expanded_raw):
        raise SshRunnerError(f"{label} path cannot contain shell metacharacters")
    return expanded


def _resolve_system_binary(name: str) -> str:
    """Resolve an executable from fixed root-owned system directories, never from inherited PATH."""
    if not name or os.path.basename(name) != name or name in (".", ".."):
        raise SshRunnerError("invalid binary name")
    for directory in _TRUSTED_BIN_DIRS:
        candidate = Path(directory) / name
        try:
            resolved = candidate.resolve(strict=True)
            info = os.lstat(resolved)
        except (OSError, RuntimeError):
            continue
        if (
            stat.S_ISREG(info.st_mode)
            and info.st_uid == 0
            and not (info.st_mode & trust.GROUP_OR_OTHER_WRITE)
            and not (info.st_mode & (stat.S_ISUID | stat.S_ISGID))
            and os.access(resolved, os.X_OK)
        ):
            return str(resolved)
    raise SshRunnerError(f"{name} binary not found in trusted system directories")


def _require_non_empty_known_hosts(known_hosts_path: Path) -> None:
    """Fail closed when known_hosts has no pinned host key entries."""
    raw = trust.read_trusted_regular_file(known_hosts_path, MAX_CONFIG_BYTES)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise SshRunnerError("known_hosts file is not valid UTF-8") from None
    has_entry = any(line.strip() and not line.lstrip().startswith("#") for line in text.splitlines())
    if not has_entry:
        raise SshRunnerError(
            "known_hosts file has no pinned host key entries; "
            "verify the target fingerprint out-of-band and pin it first"
        )


def _ensure_private_dir(directory: Path) -> None:
    if ".." in directory.parts:
        raise SshRunnerError("private directory path cannot contain parent traversal")
    expanded = directory.expanduser().absolute()
    existing = expanded
    while not existing.exists() and existing != existing.parent:
        existing = existing.parent
    if not trust.trusted_directory_chain(existing):
        raise SshRunnerError("parent directory chain is not trusted")
    expanded.mkdir(parents=True, exist_ok=True, mode=MODE_PRIVATE_DIR)
    info = os.lstat(expanded)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != trust.effective_uid():
        raise SshRunnerError("private directory is not an owner-owned directory")
    os.chmod(expanded, MODE_PRIVATE_DIR)


def _check_owner_only_file(path: Path, label: str) -> os.stat_result:
    checked = _reject_parent_traversal(path, label)
    fd, info = trust._open_checked(checked)
    os.close(fd)
    if stat.S_IMODE(info.st_mode) & GROUP_OR_OTHER_BITS:
        raise SshRunnerError(f"{label} must be owner-only (mode 0600); group/other permissions are forbidden")
    return info


def validate_key_path(key_path: Path) -> Path:
    checked = _reject_parent_traversal(key_path, "key_path").absolute()
    default_ssh_dir = (Path.home() / ".ssh").absolute()
    if (
        checked.parent == default_ssh_dir
        or checked.parent.resolve(strict=False) == default_ssh_dir.resolve(strict=False)
        or checked.parent.name == ".ssh"
    ) and checked.name.startswith("id_"):
        raise SshRunnerError(
            "auto-discovery or binding of default ~/.ssh/id_* keys is forbidden; use a dedicated SAFO key"
        )
    _check_owner_only_file(checked, "key_path")
    return checked


def validate_known_hosts_path(known_hosts_path: Path) -> Path:
    checked = _reject_parent_traversal(known_hosts_path, "known_hosts_path").absolute()
    trust.trusted_regular_file(checked)
    return checked


def _check_config_location(config_path: Path) -> Path:
    checked = _reject_parent_traversal(config_path, "config").absolute()
    if _is_inside_git_repo(checked) and not _is_in_temp_dir(checked):
        raise SshRunnerError("ssh-targets.yaml must not live inside a git repository")
    return checked


def load_inventory(config_path: Path) -> dict[str, TargetConfig]:
    checked = _check_config_location(config_path)
    _check_owner_only_file(checked, "config")
    raw_bytes = trust.read_trusted_regular_file(checked, MAX_CONFIG_BYTES)
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise SshRunnerError("ssh-targets.yaml is not valid UTF-8") from None
    parsed = _safe_load(raw_text, "ssh-targets.yaml")
    if parsed is None:
        return {}
    if not isinstance(parsed, dict):
        raise SshRunnerError("ssh-targets.yaml must be a YAML mapping")
    extra_top = set(parsed) - {"targets"}
    if extra_top:
        raise SshRunnerError("ssh-targets.yaml contains unsupported top-level keys")
    raw_targets = parsed.get("targets", {})
    if raw_targets is None:
        return {}
    if not isinstance(raw_targets, dict):
        raise SshRunnerError("ssh-targets.yaml: 'targets' must be a mapping")
    targets: dict[str, TargetConfig] = {}
    for raw_alias, entry in raw_targets.items():
        alias = validate_alias(str(raw_alias))
        if not isinstance(entry, dict):
            raise SshRunnerError(f"target '{alias}' must be a mapping")
        unknown_keys = set(entry) - _TARGET_KEYS
        if unknown_keys:
            raise SshRunnerError(f"target '{alias}' contains unsupported keys")
        host = validate_host(entry.get("host"))
        user = validate_user(entry.get("user"))
        port = validate_port(entry.get("port", 22))
        key_mode = entry.get("key_mode")
        if not isinstance(key_mode, str) or key_mode not in KEY_MODES:
            raise SshRunnerError(f"target '{alias}' has invalid key_mode")
        raw_key_path = entry.get("key_path")
        raw_known_hosts = entry.get("known_hosts_path")
        if not isinstance(raw_key_path, str) or not raw_key_path.strip():
            raise SshRunnerError(f"target '{alias}' is missing key_path")
        if not isinstance(raw_known_hosts, str) or not raw_known_hosts.strip():
            raise SshRunnerError(f"target '{alias}' is missing known_hosts_path")
        key_path = _reject_parent_traversal(Path(raw_key_path), "key_path").absolute()
        known_hosts_path = _reject_parent_traversal(Path(raw_known_hosts), "known_hosts_path").absolute()
        access_mode = entry.get("access_mode", "read-only")
        if not isinstance(access_mode, str) or access_mode not in ACCESS_MODES:
            raise SshRunnerError(f"target '{alias}' has invalid access_mode")
        data_class = entry.get("data_class", "private")
        if not isinstance(data_class, str) or data_class not in DATA_CLASSES:
            raise SshRunnerError(f"target '{alias}' has invalid data_class")
        targets[alias] = TargetConfig(
            alias=alias,
            host=host,
            user=user,
            port=port,
            key_mode=key_mode,
            key_path=key_path,
            known_hosts_path=known_hosts_path,
            access_mode=access_mode,
            data_class=data_class,
        )
    return targets


def save_inventory(config_path: Path, targets: Mapping[str, TargetConfig]) -> None:
    checked = _check_config_location(config_path)
    _ensure_private_dir(checked.parent)
    validated_targets: dict[str, dict[str, Any]] = {}
    for alias, target in sorted(targets.items()):
        safe_alias = validate_alias(alias)
        safe_host = validate_host(target.host)
        safe_user = validate_user(target.user)
        safe_port = validate_port(target.port)
        safe_key = _reject_parent_traversal(target.key_path, "key_path").absolute()
        safe_kh = _reject_parent_traversal(target.known_hosts_path, "known_hosts_path").absolute()
        validated_targets[safe_alias] = {
            "host": safe_host,
            "user": safe_user,
            "port": safe_port,
            "key_mode": target.key_mode,
            "key_path": str(safe_key),
            "known_hosts_path": str(safe_kh),
            "access_mode": target.access_mode,
            "data_class": target.data_class,
        }
    payload: dict[str, Any] = {"targets": validated_targets}
    serialized = yaml.safe_dump(payload, sort_keys=True)
    tmp_name = f".{checked.name}.{secrets.token_hex(8)}.tmp"
    tmp_path = checked.parent / tmp_name
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, MODE_PRIVATE_FILE)
    try:
        os.fchmod(fd, MODE_PRIVATE_FILE)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, checked)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def append_audit_entry(
    audit_path: Path,
    *,
    alias: str,
    action: str,
    probe: str | None,
    exit_code: int,
    key_mode: str,
    issue: str | None,
) -> None:
    """Append a metadata-only JSONL audit entry (never secrets, PINs, or raw output)."""
    checked = _reject_parent_traversal(audit_path, "audit_log").absolute()
    _ensure_private_dir(checked.parent)
    entry = {
        "timestamp": dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "alias": alias,
        "action": action,
        "probe": probe,
        "exit_code": int(exit_code),
        "key_mode": key_mode,
        "issue": issue,
    }
    line = (json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(checked, flags, MODE_PRIVATE_FILE)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != trust.effective_uid():
            raise SshRunnerError("audit log is not an owner-owned regular file")
        os.fchmod(fd, MODE_PRIVATE_FILE)
        os.write(fd, line)
    finally:
        os.close(fd)


def build_diag_command(probe: str, unit: str | None = None, *, lines: int = DEFAULT_JOURNAL_LINES) -> str:
    """Map a closed-allowlist diagnostic probe name to its fixed remote command."""
    if probe not in DIAG_PROBES:
        raise SshRunnerError(f"unsupported diagnostic probe '{probe}'")
    if probe in {"service-status", "journal"}:
        if not unit:
            raise SshRunnerError(f"probe '{probe}' requires a systemd unit name")
        safe_unit = validate_unit(unit)
        if probe == "service-status":
            return f"systemctl status --no-pager -- {safe_unit}"
        if type(lines) is not int or not 1 <= lines <= MAX_JOURNAL_LINES:
            raise SshRunnerError(f"--lines must be an integer between 1 and {MAX_JOURNAL_LINES}")
        return f"journalctl -u {safe_unit} -n {lines} --no-pager"
    if unit is not None:
        raise SshRunnerError(f"probe '{probe}' does not accept a unit argument")
    fixed_commands = {
        "uptime": "uptime",
        "disk": "df -h",
        "memory": "free -h",
        "sockets": "ss -tulnp",
        "twingate-status": "twingate status",
        "routes": "ip route show",
        "dns": "resolvectl status",
    }
    return fixed_commands[probe]


def _is_allowed_service_unit(unit: str) -> bool:
    if not UNIT_RE.fullmatch(unit) or unit.startswith("-"):
        return False
    lower = unit.lower()
    return not any(token in lower for token in _BLOCKED_UNIT_TOKENS)


def check_blocked_exec_command(command_args: Sequence[str]) -> str | None:
    """Enforce a strict closed allowlist of bounded maintenance commands for lease-gated-write exec.

    Returns None when the command matches an allowlisted maintenance shape, or a fixed block reason otherwise.
    All wrappers (env, sudo, etc.), interpreters, path-qualified binaries, shell metacharacters, and unlisted
    commands are denied by default; arbitrary mutations must use a 5-part pack-linux-platform plan for the owner.
    """
    if not command_args:
        return "empty-command"

    for tok in command_args:
        if not tok:
            return "empty-token"
        if "$(" in tok or "${" in tok:
            return "shell-metacharacter"
        for ch in tok:
            if (
                ch in _SHELL_META_CHARS
                or ch.isspace()
                or ord(ch) < 32
                or ord(ch) == 127
                or unicodedata.category(ch) in {"Cc", "Cf"}
            ):
                return "shell-metacharacter"
        if "docker.sock" in tok.lower():
            return "docker-escalation"

    exe = command_args[0]
    if "/" in exe:
        return "path-qualified-binary"
    if exe.lower() in {"docker", "dockerd", "docker-compose"}:
        return "docker-escalation"

    if exe == "systemctl":
        if len(command_args) != 3:
            return "invalid-systemctl-args"
        action, unit = command_args[1], command_args[2]
        if action not in _ALLOWED_SERVICE_ACTIONS:
            return "disallowed-systemctl-action"
        if not _is_allowed_service_unit(unit):
            return "blocked-unit"
        return None

    if exe == "service":
        if len(command_args) != 3:
            return "invalid-service-args"
        unit, action = command_args[1], command_args[2]
        if action not in _ALLOWED_SERVICE_ACTIONS:
            return "disallowed-service-action"
        if not _is_allowed_service_unit(unit):
            return "blocked-unit"
        return None

    if exe == "journalctl":
        if len(command_args) != 2:
            return "invalid-journalctl-args"
        flag = command_args[1]
        if _VACUUM_TIME_RE.fullmatch(flag) or _VACUUM_SIZE_RE.fullmatch(flag):
            return None
        return "disallowed-journalctl-args"

    if exe == "apt-get":
        if len(command_args) == 2 and command_args[1] == "update":
            return None
        return "disallowed-apt-get-args"

    if exe == "logrotate":
        if len(command_args) != 3 or command_args[1] != "-f":
            return "invalid-logrotate-args"
        prefix = "/etc/logrotate.d/"
        target = command_args[2]
        if not target.startswith(prefix):
            return "disallowed-logrotate-path"
        name = target[len(prefix) :]
        if "/" in name or ".." in name or not _LOGROTATE_NAME_RE.fullmatch(name):
            return "disallowed-logrotate-path"
        return None

    if exe == "twingate":
        if len(command_args) == 2 and command_args[1] == "status":
            return None
        return "disallowed-twingate-args"

    return "unlisted-command"


def clean_ssh_env(base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return a subprocess environment with SSH agent and askpass variables stripped."""
    env = dict(os.environ if base_env is None else base_env)
    for key in _STRIPPED_SSH_ENV_KEYS:
        env.pop(key, None)
    return env


def build_ssh_argv(
    target: TargetConfig,
    remote_command: str,
    *,
    batch_mode: bool,
    ssh_bin: str | None = None,
) -> list[str]:
    """Construct a strict, shell-free OpenSSH argv using a pinned absolute system binary."""
    safe_key_path = _reject_whitespace_and_control(os.fspath(target.key_path), "key_path")
    safe_known_hosts = _reject_whitespace_and_control(os.fspath(target.known_hosts_path), "known_hosts_path")
    if any(ch in _PATH_META_CHARS for ch in safe_key_path):
        raise SshRunnerError("key_path cannot contain shell metacharacters")
    if any(ch in _PATH_META_CHARS for ch in safe_known_hosts):
        raise SshRunnerError("known_hosts_path cannot contain shell metacharacters")
    safe_user = validate_user(target.user)
    safe_host = validate_host(target.host)
    binary = _resolve_system_binary("ssh") if ssh_bin is None else ssh_bin
    return [
        binary,
        "-F",
        "/dev/null",
        "-T",
        "-i",
        safe_key_path,
        "-p",
        str(target.port),
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        f"UserKnownHostsFile={safe_known_hosts}",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ForwardX11=no",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "ConnectTimeout=10",
        "-o",
        f"BatchMode={'yes' if batch_mode else 'no'}",
        "--",
        f"{safe_user}@{safe_host}",
        remote_command,
    ]


def _stdin_is_tty(stdin: TextIO | None = None) -> bool:
    stream = sys.stdin if stdin is None else stdin
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError, OSError):
        return False


def _scrub_output(text: str, env: Mapping[str, str] | None = None) -> str:
    clipped = text[:MAX_OUTPUT_CHARS]
    terms = stdout_dlp.load_private_terms_from_env(env)
    redacted, _ = stdout_dlp.redact_text(clipped, deny_terms=terms)
    return redacted


def _emit_data_class_reminder(target: TargetConfig, err: TextIO) -> None:
    if target.data_class in {"private", "sensitive"}:
        err.write(
            f"[safo-ssh] data_class={target.data_class} (alias={target.alias}): "
            "route sensitive diagnostic output to llm-local before any cloud summary.\n"
        )


def _format_target_setup_instructions(alias: str, pubkey_line: str, known_hosts_path: Path) -> str:
    """Format copy-paste setup and rollback instructions using placeholder 'host' only."""
    quoted_kh = shlex.quote(str(known_hosts_path))
    quoted_kh_dir = shlex.quote(str(known_hosts_path.parent))
    restricted_line = (
        "restrict,no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty,"
        f'command="/usr/local/libexec/safo-ro-dispatch" {pubkey_line}'
    )
    return "\n".join(
        [
            f"Target setup instructions for alias '{alias}' (replace 'host' with your target):",
            "",
            "1. Create unprivileged read-only account (systemd-journal/adm only; NO sudo, NO docker):",
            "   ssh -t host 'sudo useradd -r -m -s /bin/sh -G systemd-journal,adm safo-diag"
            " && sudo install -d -m 700 -o safo-diag -g safo-diag ~safo-diag/.ssh'",
            "",
            "2. Install restricted authorized_keys entry on target:",
            f"   {restricted_line}",
            "",
            f"3. Verify the target host key fingerprint out-of-band before pinning to {quoted_kh} (mode 0600):",
            "   a) On a trusted console or verified session on host, read the authoritative fingerprint:",
            "      ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub",
            "   b) Fetch the candidate host key into a private mktemp file and inspect its fingerprint:",
            f'      HOSTKEY_TMP=$(mktemp {quoted_kh_dir}/hostkey.XXXXXX) && chmod 600 "$HOSTKEY_TMP"'
            ' && ssh-keyscan -t ed25519 host > "$HOSTKEY_TMP" && ssh-keygen -lf "$HOSTKEY_TMP"',
            "   c) Compare both SHA256 fingerprints byte-for-byte. Only after they match, append and clean up:",
            f'      cat "$HOSTKEY_TMP" >> {quoted_kh} && rm -f "$HOSTKEY_TMP"',
            "",
            f"4. Verify end-to-end connectivity (safo-ssh fails closed until {quoted_kh} has a pinned key):",
            f"   safo-ssh test {shlex.quote(alias)}",
            "",
            "5. One-line revoke and rollback command:",
            "   ssh -t host 'sudo rm -f ~safo-diag/.ssh/authorized_keys && sudo userdel -r safo-diag'",
        ]
    )


def _read_public_key_placeholder(key_path: Path) -> str:
    pub_path = Path(f"{key_path}.pub")
    try:
        if pub_path.is_file() and not pub_path.is_symlink():
            content = pub_path.read_text(encoding="utf-8").strip()
            if content:
                return content
    except OSError:
        pass
    return "<paste-public-key-from-.pub>"


def _ensure_known_hosts_file(known_hosts_path: Path) -> Path:
    checked = _reject_parent_traversal(known_hosts_path, "known_hosts_path").absolute()
    _ensure_private_dir(checked.parent)
    if not checked.exists():
        fd = os.open(checked, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, MODE_PRIVATE_FILE)
        try:
            os.fchmod(fd, MODE_PRIVATE_FILE)
        finally:
            os.close(fd)
    return validate_known_hosts_path(checked)


def _drain_stream_bounded(stream: IO[bytes] | None, limit: int, out_buf: bytearray) -> None:
    """Read at most `limit` bytes into `out_buf` and discard any remainder without buffering it."""
    if stream is None:
        return
    try:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                break
            remaining = limit - len(out_buf)
            if remaining > 0:
                out_buf.extend(chunk[:remaining])
    finally:
        with contextlib.suppress(OSError):
            stream.close()


def _run_bounded_subprocess(
    argv: Sequence[str],
    *,
    env: Mapping[str, str],
    timeout: int,
    max_bytes: int = MAX_OUTPUT_CHARS,
) -> tuple[int, str, str]:
    """Run a child process with strictly bounded stdout/stderr memory and hard timeout."""
    proc = subprocess.Popen(  # noqa: S603 - pinned absolute binary, fixed argv, no shell
        list(argv),
        shell=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=dict(env),
    )
    stdout_buf = bytearray()
    stderr_buf = bytearray()
    t_out = threading.Thread(target=_drain_stream_bounded, args=(proc.stdout, max_bytes, stdout_buf), daemon=True)
    t_err = threading.Thread(target=_drain_stream_bounded, args=(proc.stderr, max_bytes, stderr_buf), daemon=True)
    t_out.start()
    t_err.start()
    try:
        rc = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        with contextlib.suppress(subprocess.TimeoutExpired, OSError):
            proc.wait(timeout=5)
        t_out.join(timeout=2)
        t_err.join(timeout=2)
        raise
    t_out.join(timeout=5)
    t_err.join(timeout=5)
    return int(rc), stdout_buf.decode("utf-8", errors="replace"), stderr_buf.decode("utf-8", errors="replace")


def _run_ssh_command(
    target: TargetConfig,
    remote_command: str,
    *,
    timeout: int,
    non_interactive: bool,
    out: TextIO,
    err: TextIO,
    stdin: TextIO | None = None,
    env: Mapping[str, str] | None = None,
) -> int:
    if type(timeout) is not int or not 1 <= timeout <= MAX_SSH_TIMEOUT:
        raise SshRunnerError(f"timeout must be an integer between 1 and {MAX_SSH_TIMEOUT}")
    validate_key_path(target.key_path)
    validate_known_hosts_path(target.known_hosts_path)
    _require_non_empty_known_hosts(target.known_hosts_path)

    is_yubikey = target.key_mode == "yubikey-sk"
    if is_yubikey:
        if non_interactive or not _stdin_is_tty(stdin):
            raise SshRunnerError(
                "YubiKey target requires an interactive TTY for FIDO2 PIN/touch; failing fast in non-interactive mode"
            )
        err.write(f"{YUBIKEY_PRESENCE_MSG}\n")
        err.flush()

    argv = build_ssh_argv(target, remote_command, batch_mode=not is_yubikey)
    sub_env = clean_ssh_env(env)
    try:
        rc, raw_out, raw_err = _run_bounded_subprocess(argv, env=sub_env, timeout=timeout, max_bytes=MAX_OUTPUT_CHARS)
    except subprocess.TimeoutExpired:
        err.write(f"[safo-ssh] ssh command timed out after {timeout}s\n")
        return 124
    except FileNotFoundError:
        raise SshRunnerError("ssh binary not found in trusted system directories") from None
    except OSError as exc:
        raise SshRunnerError(f"ssh execution failed: {exc}") from None

    _emit_data_class_reminder(target, err)
    if raw_out:
        out.write(_scrub_output(raw_out, env))
    if raw_err:
        err.write(_scrub_output(raw_err, env))
    return rc


def _run_ssh_keygen(cmd: Sequence[str], *, alias: str, key_mode: str, audit_path: Path) -> None:
    """Run pinned ssh-keygen and convert timeouts/missing binaries/OS errors into fail-closed SshRunnerError."""
    try:
        completed = subprocess.run(list(cmd), shell=False, timeout=MAX_SSH_TIMEOUT, check=False)  # noqa: S603
    except subprocess.TimeoutExpired:
        append_audit_entry(
            audit_path, alias=alias, action="init", probe=None, exit_code=124, key_mode=key_mode, issue=None
        )
        raise SshRunnerError(f"ssh-keygen timed out after {MAX_SSH_TIMEOUT}s") from None
    except FileNotFoundError:
        append_audit_entry(
            audit_path, alias=alias, action="init", probe=None, exit_code=127, key_mode=key_mode, issue=None
        )
        raise SshRunnerError("ssh-keygen binary not found in trusted system directories") from None
    except OSError as exc:
        append_audit_entry(
            audit_path, alias=alias, action="init", probe=None, exit_code=1, key_mode=key_mode, issue=None
        )
        raise SshRunnerError(f"ssh-keygen failed: {exc}") from None
    if completed.returncode != 0:
        append_audit_entry(
            audit_path,
            alias=alias,
            action="init",
            probe=None,
            exit_code=int(completed.returncode),
            key_mode=key_mode,
            issue=None,
        )
        raise SshRunnerError(f"ssh-keygen failed with exit code {completed.returncode}")


def _diagnose_local_twingate_timeout(err: TextIO, env: Mapping[str, str] | None = None) -> None:
    """On SSH timeout during `test`, run a bounded read-only twingate status check if installed."""
    try:
        twingate_bin = _resolve_system_binary("twingate")
    except SshRunnerError:
        err.write("[safo-ssh] timeout diagnostic: twingate CLI not found in trusted system directories\n")
        return
    try:
        rc, out_text, err_text = _run_bounded_subprocess(
            [twingate_bin, "status"],
            env=clean_ssh_env(env),
            timeout=_TWINGATE_TIMEOUT,
            max_bytes=8192,
        )
    except (subprocess.TimeoutExpired, OSError):
        err.write("[safo-ssh] timeout diagnostic: local 'twingate status' failed or timed out\n")
        return
    summary = (out_text or err_text).strip().splitlines()
    first_line = _scrub_output(summary[0], env) if summary else f"exit={rc}"
    err.write(f"[safo-ssh] timeout diagnostic (local twingate status, exit={rc}): {first_line}\n")


def _cmd_init(
    args: argparse.Namespace,
    *,
    config_path: Path,
    audit_path: Path,
    out: TextIO,
    err: TextIO,
    stdin: TextIO | None = None,
) -> int:
    alias = validate_alias(args.alias)
    key_mode = args.key_mode
    if key_mode not in KEY_MODES:
        raise SshRunnerError("invalid --key-mode")
    access_mode = args.access_mode
    if access_mode not in ACCESS_MODES:
        raise SshRunnerError("invalid --access-mode")
    data_class = args.data_class
    if data_class not in DATA_CLASSES:
        raise SshRunnerError("invalid --data-class")
    if args.resident and key_mode != "yubikey-sk":
        raise SshRunnerError("--resident is only valid with --key-mode yubikey-sk")

    host_raw = args.host
    if not host_raw:
        if args.non_interactive or not _stdin_is_tty(stdin):
            raise SshRunnerError("--host is required in non-interactive mode")
        out.write(f"Target host for alias '{alias}': ")
        out.flush()
        host_raw = (sys.stdin if stdin is None else stdin).readline().strip()
    host = validate_host(host_raw)
    user = validate_user(args.user)
    port = validate_port(args.port)

    targets = load_inventory(config_path) if config_path.exists() else {}
    if alias in targets and not args.force:
        raise SshRunnerError(f"alias '{alias}' already exists in inventory (use --force to overwrite)")

    keys_dir = default_keys_dir()
    if key_mode == "explicit-local":
        if not args.key_path:
            raise SshRunnerError("--key-path is required for --key-mode explicit-local")
        key_path = validate_key_path(Path(args.key_path))
    elif key_mode == "yubikey-sk":
        if args.non_interactive or not _stdin_is_tty(stdin):
            raise SshRunnerError(
                "yubikey-sk onboarding requires an interactive TTY for FIDO2 PIN and touch; "
                "failing fast in non-interactive mode"
            )
        key_path = (
            _reject_parent_traversal(Path(args.key_path), "key_path").absolute()
            if args.key_path
            else (keys_dir / f"{alias}.ed25519_sk").absolute()
        )
        _ensure_private_dir(key_path.parent)
        if key_path.exists() and not args.force:
            raise SshRunnerError("key file already exists (use --force or choose another path)")
        err.write(f"{YUBIKEY_PRESENCE_MSG}\n")
        err.flush()
        keygen_bin = _resolve_system_binary("ssh-keygen")
        cmd = [
            keygen_bin,
            "-t",
            "ed25519-sk",
            "-O",
            "verify-required",
            "-O",
            f"application=ssh:safo-{alias}",
        ]
        if args.resident:
            cmd.extend(["-O", "resident"])
        cmd.extend(["-f", str(key_path), "-C", f"safo-{alias}"])
        _run_ssh_keygen(cmd, alias=alias, key_mode=key_mode, audit_path=audit_path)
        if key_path.exists():
            os.chmod(key_path, MODE_PRIVATE_FILE)
        validate_key_path(key_path)
    else:  # local-ed25519
        if not args.non_interactive and not _stdin_is_tty(stdin):
            raise SshRunnerError("local-ed25519 onboarding without --non-interactive requires an interactive TTY")
        key_path = (
            _reject_parent_traversal(Path(args.key_path), "key_path").absolute()
            if args.key_path
            else (keys_dir / f"{alias}.ed25519").absolute()
        )
        _ensure_private_dir(key_path.parent)
        if key_path.exists() and not args.force:
            raise SshRunnerError("key file already exists (use --force or choose another path)")
        keygen_bin = _resolve_system_binary("ssh-keygen")
        cmd = [keygen_bin, "-t", "ed25519", "-f", str(key_path), "-C", f"safo-{alias}"]
        if args.non_interactive:
            cmd.extend(["-N", ""])
        _run_ssh_keygen(cmd, alias=alias, key_mode=key_mode, audit_path=audit_path)
        if key_path.exists():
            os.chmod(key_path, MODE_PRIVATE_FILE)
        validate_key_path(key_path)

    known_hosts_path = _ensure_known_hosts_file(
        Path(args.known_hosts) if args.known_hosts else default_known_hosts_path()
    )
    targets[alias] = TargetConfig(
        alias=alias,
        host=host,
        user=user,
        port=port,
        key_mode=key_mode,
        key_path=key_path,
        known_hosts_path=known_hosts_path,
        access_mode=access_mode,
        data_class=data_class,
    )
    save_inventory(config_path, targets)
    append_audit_entry(
        audit_path,
        alias=alias,
        action="init",
        probe=None,
        exit_code=0,
        key_mode=key_mode,
        issue=None,
    )
    pubkey = _read_public_key_placeholder(key_path)
    out.write(_format_target_setup_instructions(alias, pubkey, known_hosts_path) + "\n")
    if getattr(args, "verify", False):
        test_args = argparse.Namespace(
            alias=alias,
            timeout=DEFAULT_SSH_TIMEOUT,
            non_interactive=args.non_interactive,
        )
        return _cmd_test(
            test_args,
            config_path=config_path,
            audit_path=audit_path,
            out=out,
            err=err,
            stdin=stdin,
        )
    return 0


def _cmd_list(config_path: Path, out: TextIO) -> int:
    targets = load_inventory(config_path) if config_path.exists() else {}
    if not targets:
        out.write("No SSH targets configured.\n")
        return 0
    for alias, target in sorted(targets.items()):
        out.write(
            f"{alias}\tuser={target.user}\tport={target.port}\t"
            f"key_mode={target.key_mode}\taccess_mode={target.access_mode}\tdata_class={target.data_class}\n"
        )
    return 0


def _load_target(config_path: Path, alias: str) -> TargetConfig:
    safe_alias = validate_alias(alias)
    targets = load_inventory(config_path)
    target = targets.get(safe_alias)
    if target is None:
        raise SshRunnerError(f"unknown target alias '{safe_alias}'")
    return target


def _cmd_test(
    args: argparse.Namespace,
    *,
    config_path: Path,
    audit_path: Path,
    out: TextIO,
    err: TextIO,
    stdin: TextIO | None = None,
    env: Mapping[str, str] | None = None,
) -> int:
    target = _load_target(config_path, args.alias)
    rc = _run_ssh_command(
        target,
        "uptime",
        timeout=args.timeout,
        non_interactive=args.non_interactive,
        out=out,
        err=err,
        stdin=stdin,
        env=env,
    )
    if rc == 124:
        _diagnose_local_twingate_timeout(err, env)
    append_audit_entry(
        audit_path,
        alias=target.alias,
        action="test",
        probe="uptime",
        exit_code=rc,
        key_mode=target.key_mode,
        issue=None,
    )
    return rc


def _cmd_diag(
    args: argparse.Namespace,
    *,
    config_path: Path,
    audit_path: Path,
    out: TextIO,
    err: TextIO,
    stdin: TextIO | None = None,
    env: Mapping[str, str] | None = None,
) -> int:
    target = _load_target(config_path, args.alias)
    remote_cmd = build_diag_command(args.probe, args.unit, lines=args.lines)
    rc = _run_ssh_command(
        target,
        remote_cmd,
        timeout=args.timeout,
        non_interactive=args.non_interactive,
        out=out,
        err=err,
        stdin=stdin,
        env=env,
    )
    append_audit_entry(
        audit_path,
        alias=target.alias,
        action="diag",
        probe=args.probe,
        exit_code=rc,
        key_mode=target.key_mode,
        issue=None,
    )
    return rc


def _verify_write_lease(alias: str, issue: str, lease_id: str, broker_socket: str | None = None) -> None:
    scope = f"ssh-write:{alias}"
    client = ApprovalBrokerClient(socket_path=broker_socket)
    try:
        receipt = client.authorize_brokered_action(scope, issue, "0", lease_id=lease_id)
    except LeaseError as exc:
        raise SshRunnerError(f"write lease verification failed: {exc}") from None
    if (
        not isinstance(receipt, dict)
        or receipt.get("lease_id") != lease_id
        or receipt.get("revoked_at") is not None
        or scope not in receipt.get("scope", ())
        or issue not in receipt.get("issues", ())
    ):
        raise SshRunnerError("write lease receipt did not match alias, scope, or issue")


def _run_exec_subcommand(
    args: argparse.Namespace,
    *,
    config_path: Path,
    audit_path: Path,
    out: TextIO,
    err: TextIO,
    stdin: TextIO | None = None,
    env: Mapping[str, str] | None = None,
) -> int:
    target = _load_target(config_path, args.alias)
    issue = validate_issue(args.issue)
    cmd_tokens = list(args.cmd)
    if cmd_tokens and cmd_tokens[0] == "--":
        cmd_tokens = cmd_tokens[1:]
    if not cmd_tokens:
        raise SshRunnerError("exec requires a remote command after '--'")

    if target.access_mode != "lease-gated-write":
        append_audit_entry(
            audit_path,
            alias=target.alias,
            action="exec",
            probe=None,
            exit_code=2,
            key_mode=target.key_mode,
            issue=issue,
        )
        err.write(
            f"[safo-ssh] refused: target '{target.alias}' is read-only. "
            "Emit a 5-part pack-linux-platform plan (target, change, evidence, blast radius, rollback) "
            "and hand the owner a copy-paste command: ssh -t host 'sudo ...'\n"
        )
        return 2

    blocked = check_blocked_exec_command(cmd_tokens)
    if blocked is not None:
        append_audit_entry(
            audit_path,
            alias=target.alias,
            action="exec",
            probe=None,
            exit_code=2,
            key_mode=target.key_mode,
            issue=issue,
        )
        raise SshRunnerError(f"command hard-blocked by policy ({blocked})")

    lease_id = validate_lease_id(args.lease_id)
    try:
        _verify_write_lease(target.alias, issue, lease_id, broker_socket=args.broker_socket)
    except SshRunnerError:
        append_audit_entry(
            audit_path,
            alias=target.alias,
            action="exec",
            probe=None,
            exit_code=2,
            key_mode=target.key_mode,
            issue=issue,
        )
        raise

    remote_cmd = shlex.join(cmd_tokens)
    rc = _run_ssh_command(
        target,
        remote_cmd,
        timeout=args.timeout,
        non_interactive=args.non_interactive,
        out=out,
        err=err,
        stdin=stdin,
        env=env,
    )
    append_audit_entry(
        audit_path,
        alias=target.alias,
        action="exec",
        probe=None,
        exit_code=rc,
        key_mode=target.key_mode,
        issue=issue,
    )
    return rc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="safo-ssh", allow_abbrev=False)
    parser.add_argument("--config", help="override ~/.config/safo/ssh-targets.yaml")
    parser.add_argument("--audit-log", help="override ~/.local/state/safo/ssh-audit.jsonl")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="onboard a target alias with YubiKey or local SSH key")
    p_init.add_argument("alias")
    p_init.add_argument("--host")
    p_init.add_argument("--user", default="safo-diag")
    p_init.add_argument("--port", type=int, default=22)
    p_init.add_argument("--key-mode", choices=sorted(KEY_MODES), default="yubikey-sk")
    p_init.add_argument("--key-path")
    p_init.add_argument("--known-hosts")
    p_init.add_argument("--access-mode", choices=sorted(ACCESS_MODES), default="read-only")
    p_init.add_argument("--data-class", choices=sorted(DATA_CLASSES), default="private")
    p_init.add_argument("--resident", action="store_true", help="pass -O resident for yubikey-sk")
    p_init.add_argument("--non-interactive", action="store_true")
    p_init.add_argument("--force", action="store_true")
    p_init.add_argument("--verify", action="store_true", help="run safo-ssh test immediately after init")

    sub.add_parser("list", help="list configured SSH target aliases")

    p_test = sub.add_parser("test", help="test read-only connectivity to a configured alias")
    p_test.add_argument("alias")
    p_test.add_argument("--timeout", type=int, default=DEFAULT_SSH_TIMEOUT)
    p_test.add_argument("--non-interactive", action="store_true")

    p_diag = sub.add_parser("diag", help="run a closed-allowlist read-only diagnostic probe")
    p_diag.add_argument("alias")
    p_diag.add_argument("probe", choices=sorted(DIAG_PROBES))
    p_diag.add_argument("unit", nargs="?", default=None)
    p_diag.add_argument("--lines", type=int, default=DEFAULT_JOURNAL_LINES)
    p_diag.add_argument("--timeout", type=int, default=DEFAULT_SSH_TIMEOUT)
    p_diag.add_argument("--non-interactive", action="store_true")

    p_exec = sub.add_parser("exec", help="run a lease-gated command on a lease-gated-write alias")
    p_exec.add_argument("alias")
    p_exec.add_argument("--issue", required=True, metavar="OWNER/REPO#N")
    p_exec.add_argument("--lease-id", default=None)
    p_exec.add_argument("--broker-socket", default=None)
    p_exec.add_argument("--timeout", type=int, default=DEFAULT_SSH_TIMEOUT)
    p_exec.add_argument("--non-interactive", action="store_true")
    p_exec.add_argument("cmd", nargs="*")

    return parser


def run_cli(
    argv: Sequence[str] | None = None,
    *,
    out: TextIO | None = None,
    err: TextIO | None = None,
    stdin: TextIO | None = None,
    env: Mapping[str, str] | None = None,
) -> int:
    stdout = sys.stdout if out is None else out
    stderr = sys.stderr if err is None else err
    parser = build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    config_path = Path(args.config) if args.config else default_config_path()
    audit_path = Path(args.audit_log) if args.audit_log else default_audit_log_path()

    try:
        if args.command == "init":
            return _cmd_init(args, config_path=config_path, audit_path=audit_path, out=stdout, err=stderr, stdin=stdin)
        if args.command == "list":
            return _cmd_list(config_path, stdout)
        if args.command == "test":
            return _cmd_test(
                args, config_path=config_path, audit_path=audit_path, out=stdout, err=stderr, stdin=stdin, env=env
            )
        if args.command == "diag":
            return _cmd_diag(
                args, config_path=config_path, audit_path=audit_path, out=stdout, err=stderr, stdin=stdin, env=env
            )
        if args.command == "exec":
            return _run_exec_subcommand(
                args, config_path=config_path, audit_path=audit_path, out=stdout, err=stderr, stdin=stdin, env=env
            )
        raise SshRunnerError(f"unknown subcommand '{args.command}'")
    except (SshRunnerError, ConfigError) as exc:
        stderr.write(f"[safo-ssh] error: {exc}\n")
        return 2
