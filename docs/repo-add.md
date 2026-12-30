# Atomic repository onboarding (`safo repo`)

`safo repo add` atomically registers a GitHub repository in both `agents.yaml` (`hooks.tracking_repos` and `repos:`)
and `board.yaml` (`repositories:`) with strict validation, `0600` backups, crash-recovery journaling, automatic
rollback on error, and cryptographic or OS-boundary owner authorization.

## CIA impact and hardening level

- **Confidentiality:** Refuses silent `data_class` downgrades (such as `private -> public` or `sensitive -> internal`),
  enforces `0600` permissions on modified config files and backups inside a `0700` directory, renders unified diffs
  from comment-stripped canonical YAML so unrelated comments cannot leak into stdout or logs, and never prints secrets.
- **Integrity:** Confines directory and file opens with `dir_fd`, `O_NOFOLLOW`, `O_NONBLOCK`, and `st_nlink == 1`;
  validates both updated YAML files against SAFO's real loaders (base `agents.yaml`, merged `agents.local.yaml`, and
  `board.yaml`) before committing; writes a `0600` crash-recovery journal before the first atomic replace; and rolls
  back both files automatically on any write error, directory `fsync` error, or post-commit read-back error. If a prior
  crash leaves the crash-recovery journal on disk, subsequent `safo repo add` runs fail closed without mutating disk
  until the owner runs authorized `safo repo recover` bound to the exact journal and backup digests.
- **Availability:** Locks config directories with a bounded `flock` wait, leaves existing entries untouched on
  validation failure or no-op re-runs, and prints a copy-paste one-line command when run without authorization.
- **Hardening level chosen:** Cryptographic or OS-boundary owner authorization for every write: root-owned
  `approvalbroker` Unix domain socket (`--use-broker`), single-use hardware-key-signed receipts (`--approval-token`),
  or in-band hardware-key signing at an owner terminal verified against root-owned `/etc/safo/model-approval-signers`
  and `/etc/safo/model-approval-revoked`. Unauthenticated bare PTY confirmation is not accepted.

## Commands

### Register a repository (`safo repo add`)

```bash
safo repo add OWNER/REPO \
  --data-class public \
  --stage development \
  --gate "CI green" \
  --gate-app-id 15368 \
  --area Core
```

Flags:

- `--data-class {public,internal,private,sensitive}` (required): classification written to `agents.yaml` `repos:`.
- `--stage {development,production}` (required): lifecycle stage matching SAFO's configured repository stages.
- `--gate NAME`: required check run name (default: `"CI green"`).
- `--gate-app-id ID`: optional positive integer GitHub App ID pinning the gate check (for example `15368` for GitHub Actions).
- `--area NAME`: optional `default_area` option name in `board.yaml` (validated against the board's `Area` field options).
- `--config-dir PATH`: directory containing `agents.yaml` and `board.yaml` (default: `$XDG_CONFIG_HOME/safo` or `~/.config/safo`).
- `--agents PATH` / `--agents-local PATH` / `--board PATH`: explicit overrides for `agents.yaml`, `agents.local.yaml`, or `board.yaml` (all resolved paths are bound into the approval digest).
- `--backup-dir PATH`: private `0700` directory for `0600` backups (bound into the approval digest; default: `<config-dir>/backups`).
- `--allow-reclassify`: explicitly permit a `data_class` downgrade (still requires owner hardware-key or broker approval bound to `allow_reclassify: true` and the exact `previous_data_class`).
- `--dry-run`: validate both candidate YAML documents (including merged `agents.local.yaml`), enforce downgrade guards, and print comment-stripped `diff -u` without modifying disk.
- `--approval-token NONCE`: consume one single-use, exact-parameter hardware-key approval receipt created by `safo repo approve`.
- `--use-broker`: request live exact-parameter authorization over the root-owned `approvalbroker` Unix domain socket (verified with `expected_uid=0` and `SO_PEERCRED`).
- `--approval-state-dir PATH`: private `0700` store for single-use receipts and replay logs (default: `~/.local/state/safo/repo-add-approvals`).
- `--approval-ttl SECONDS`: TTL for broker or receipt approvals (`1` to `900`, default `300`).
- `--key PATH`: explicit hardware signing key file for in-band terminal signing or receipt minting.
- `--gui` / `--no-gui`: force askpass dialog or terminal signing prompts.
- `--non-interactive`: never prompt at a terminal; require `--approval-token` or `--use-broker`.
- `--json`: print structured single-line JSON output.

### Mint a single-use hardware-key approval receipt (`safo repo approve`)

When an agent requests onboarding and the root-owned `approvalbroker` service is not installed, the owner can sign a
single-use, exact-parameter receipt at their terminal with an enrolled hardware security key (YubiKey):

```bash
safo repo approve OWNER/REPO --data-class public --stage development --area Core
```

`safo repo approve` displays the comment-stripped unified diff, resolved backup directory, and `action_digest`, prompts
for terminal confirmation and a hardware-key touch, verifies the OpenSSH signature against
`/etc/safo/model-approval-signers` and `/etc/safo/model-approval-revoked`, writes the receipt at mode `0600`, and
prints the exact one-line `safo repo add ... --approval-token <nonce>` command (preserving any explicit `--config-dir`,
`--agents`, `--agents-local`, `--board`, `--backup-dir`, and `--approval-state-dir` flags).

### Recover an incomplete transaction (`safo repo recover`)

If a crash (`SIGKILL`) interrupts a commit between the first and second file replace, subsequent `safo repo add` runs
fail closed without modifying disk. Run `safo repo recover` at an owner terminal (with an enrolled hardware key) or with
`--use-broker`: SAFO inspects the crash-recovery journal and both `0600` backups under lock, binds the owner approval
to the exact journal and backup SHA-256 digests, re-verifies them under lock before restoring, and clears the journal.

## Security guarantees

1. **No silent `data_class` downgrade:** Sensitivity order is `sensitive > private > internal > public`. Lowering an
   existing repository's classification (including implicit `private` entries, `agents.local.yaml` overrides, or
   case-variant slugs) is refused unless `--allow-reclassify` is set and explicitly approved.
2. **Exact-parameter, single-use binding:** Both `approvalbroker` requests and hardware-key receipts bind the SHA-256
   digest of the canonical JSON action (`repo`, `data_class`, `stage`, `gate`, `gate_app_id`, `area`, `agents_path`,
   `agents_local_path`, `board_path`, `backup_dir`, `allow_reclassify`, and `previous_data_class`) plus a bounded TTL
   (`<= 900s`) and single-use nonce. Replayed, expired, or parameter-tampered tokens are rejected fail-closed. No bare
   PTY `"y"` confirmation can bypass hardware-key or broker authorization.
3. **Filesystem confinement, crash-recovery journal, and atomic rollback:** Symlinks, hardlinks (`st_nlink != 1`),
   FIFOs, non-regular files, and group- or world-writable config directories or files are refused via `dir_fd` +
   `O_NOFOLLOW` + `fstat`. Because POSIX cannot atomically rename two distinct files in one syscall, `safo repo add`
   writes `0600` backups of both files and persists a `0600` crash-recovery journal before the first atomic replace,
   clearing the journal only after both files and post-commit loader read-back succeed (so journal cleanup errors never
   roll back an already-verified commit). Any write error, directory `fsync` failure, or read-back failure during
   commit automatically rolls back both files; if a prior crash leaves the journal behind, `safo repo add` fails closed
   until the owner authorizes `safo repo recover` bound to the exact journal and backup digests.
4. **Idempotency:** Re-running with unchanged values performs no writes and creates no backups, while preserving
   existing `area_rules`, `method`, and DLP path policies (`private_paths`, `sensitive_paths`, `public_paths`).

## Portable edition parity

This command has zero hardcoded personal paths, usernames, hostnames, or board IDs. All config, backup, and approval
state paths are configurable via flags and XDG environment variables, so the same module and tests port directly to the
portable edition (SHIT).
