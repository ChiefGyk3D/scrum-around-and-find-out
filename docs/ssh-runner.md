# Brokered `safo-ssh` troubleshooting runner

`safo-ssh` is SAFO's fail-closed SSH troubleshooting runner and onboarding wizard (`SAFO#1377`). It separates
routine read-only diagnostics from state-changing operations, strips agent forwarding and ambient SSH agent sockets,
and scrubs diagnostic output through SAFO's DLP redactor before it reaches the terminal.

## Inventory and trust boundary

Target aliases live in a local-only inventory file at `~/.config/safo/ssh-targets.yaml` (overrideable with
`--config` for tests). `safo-ssh` enforces:

- File mode `0600` (owner-only; group or other permissions are refused).
- `O_NOFOLLOW` and a trusted ancestor directory chain via SAFO's trust module.
- Never stored inside a git repository (except inside a test temporary directory).
- Strict alias validation (`[a-z0-9][a-z0-9_-]{0,31}`), strict host/user/port validation, path metacharacter and
  whitespace rejection, and fail-closed default `access_mode: read-only` and `data_class: private`.

Every SSH invocation runs without a shell, pins absolute root-owned OpenSSH binaries from system directories,
strips `SSH_AUTH_SOCK`, `SSH_AGENT_PID`, `SSH_ASKPASS`, and `DISPLAY` from the subprocess environment, enforces a
non-empty `UserKnownHostsFile`, bounds stdout/stderr capture in memory, and passes:

- `-F /dev/null` (isolates from ambient `~/.ssh/config` and `/etc/ssh/ssh_config`)
- `-o IdentitiesOnly=yes`
- `-o StrictHostKeyChecking=yes`
- `-o UserKnownHostsFile=<pinned>`
- `-o ForwardAgent=no`
- `-o ForwardX11=no`
- `-o ClearAllForwardings=yes`
- `-o ConnectTimeout=10`

All commands are bounded by a hard timeout (`--timeout`, default 30s, max 120s).

## Key modes (`safo-ssh init`)

`safo-ssh init <alias>` onboards a target alias and supports three key modes:

1. **`yubikey-sk` (recommended default):** generates a FIDO2 hardware-backed `ed25519-sk` key with
   `-O verify-required -O application=ssh:safo-<alias>` (plus `-O resident` when `--resident` is passed). Before
   calling `ssh-keygen` or `ssh`, `safo-ssh` prints a presence prompt to stderr and hands the TTY directly to OpenSSH.
   It never reads, logs, echoes, or stores FIDO2 PINs or passphrases, and fails fast if no TTY is available.
2. **`local-ed25519`:** generates a dedicated `0600` software key under `~/.local/share/safo-dev/ssh/<alias>.ed25519`.
3. **`explicit-local`:** binds an explicitly supplied `--key-path` after verifying it is owner-only (`0600`), not a
   symlink, and not a default `~/.ssh/id_*` key.

Pass `--verify` to run `safo-ssh test <alias>` immediately after onboarding when the remote account and pinned host
key are already in place.

```bash
# Recommended: YubiKey FIDO2 hardware key
safo-ssh init lab-box --host host --user safo-diag --key-mode yubikey-sk

# Dedicated local software key
safo-ssh init lab-box --host host --user safo-diag --key-mode local-ed25519

# Explicit existing dedicated key (never ~/.ssh/id_*)
safo-ssh init lab-box --host host --user safo-diag --key-mode explicit-local --key-path ~/.local/share/safo-dev/ssh/lab.ed25519
```

## Target host setup and rollback

After generating or binding a key, `safo-ssh init` prints copy-paste setup instructions using placeholder `host`
(never leaking real hostnames into docs or logs):

1. Create an unprivileged read-only account (`safo-diag` in `systemd-journal` and `adm`, with NO `sudo` and NO
   `docker` group):

   ```bash
   ssh -t host 'sudo useradd -r -m -s /bin/sh -G systemd-journal,adm safo-diag && sudo install -d -m 700 -o safo-diag -g safo-diag ~safo-diag/.ssh'
   ```

2. Install a restricted `authorized_keys` line on the target:

   ```text
   restrict,no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty,command="/usr/local/libexec/safo-ro-dispatch" <pubkey>
   ```

3. Verify the target host key fingerprint out-of-band before pinning into `~/.local/share/safo-dev/ssh/known_hosts`:

   ```bash
   # On a trusted console or verified session on host:
   ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub

   # On your workstation, fetch into a private mktemp file and verify the fingerprint matches byte-for-byte:
   HOSTKEY_TMP=$(mktemp "${HOME}/.local/share/safo-dev/ssh/hostkey.XXXXXX") && chmod 600 "$HOSTKEY_TMP"
   ssh-keyscan -t ed25519 <target-host> > "$HOSTKEY_TMP" && ssh-keygen -lf "$HOSTKEY_TMP"

   # Only after the SHA256 fingerprints match:
   cat "$HOSTKEY_TMP" >> ~/.local/share/safo-dev/ssh/known_hosts && rm -f "$HOSTKEY_TMP"
   ```

4. Verify connectivity with `safo-ssh test <alias>` (fails closed until `known_hosts` contains a pinned entry).
5. One-line revoke and rollback:

   ```bash
   ssh -t host 'sudo rm -f ~safo-diag/.ssh/authorized_keys && sudo userdel -r safo-diag'
   ```

## Commands

- `safo-ssh list`: lists configured target aliases and their `key_mode`, `access_mode`, and `data_class`.
- `safo-ssh test <alias>`: runs a minimal read-only `uptime` connectivity probe and diagnoses local VPN/overlay
  connector status if the SSH connection times out.
- `safo-ssh diag <alias> <probe> [unit] [--lines N]`: runs a probe from the closed allowlist:
  - `uptime`, `disk`, `memory`, `sockets`, overlay-network status probe, `routes`, `dns`
  - `service-status <unit>` (unit strictly validated against `^[A-Za-z0-9@._:-]{1,128}$`, no leading `-`)
  - `journal <unit> [--lines N]` (`--lines` bounded `1..500`, default `50`)
- `safo-ssh exec <alias> --issue OWNER/REPO#N --lease-id <32-hex> -- <cmd...>`:
  - Refused by default on `read-only` targets, instructing the caller to emit a 5-part `pack-linux-platform` plan
    plus a copy-paste `ssh -t host 'sudo ...'` command for the owner.
  - On `lease-gated-write` targets, requires a verified task-scoped YubiKey lease from the approval broker bound to
    `issue` and scope `ssh-write:<alias>`.
  - Enforces a **strict closed allowlist** of bounded maintenance commands (denying `env`, `env -S`, all command
    wrappers, all shell/script interpreters, all path-qualified binaries containing `/`, shell metacharacters,
    Docker socket paths, and every unlisted command even with a valid lease):
    - `systemctl <status|reload|restart> <unit>` (blocking units containing `reboot`, `poweroff`, `halt`, `shutdown`, `kexec`, `rescue`, `emergency`, `docker`, `containerd`, or `sshd`)
    - `service <unit> <status|reload|restart>` (same blocked unit tokens)
    - `journalctl --vacuum-time=<N[smhdw]>` or `journalctl --vacuum-size=<N[KMG]>`
    - `apt-get update`
    - `logrotate -f /etc/logrotate.d/<name>` (strict filename regex, no `..` or `/`)
    - Overlay-network status check
  - Any other host mutation falls back to `pack-linux-platform`'s 5-part plan and an owner copy-paste
    `ssh -t host 'sudo ...'` command.

## Output scrubbing and audit log

- Captured stdout and stderr pass through SAFO's DLP redactor before printing, with bounded memory capture.
- Targets with `data_class: private` or `sensitive` emit a reminder header directing callers to route sensitive logs
  to `llm-local` before any cloud summary.
- Metadata-only JSONL audit records (`timestamp`, `alias`, `action`, `probe`, `exit_code`, `key_mode`, `issue`) are
  appended to `~/.local/state/safo/ssh-audit.jsonl` (mode `0600`). Secrets, FIDO2 PINs, passphrases, command
  arguments, and raw command output are never written to the audit log.
