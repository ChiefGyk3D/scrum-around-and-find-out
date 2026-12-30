# Atomic repository onboarding (`safo repo`)

`safo repo add` atomically registers a GitHub repository in both `agents.yaml` (`hooks.tracking_repos` and `repos:`)
and `board.yaml` (`repositories:`) with strict validation, `0600` backups, automatic rollback on error, and
owner-authorized execution.

## CIA impact and hardening level

- **Confidentiality:** Refuses silent `data_class` downgrades (such as `private -> public` or `sensitive -> internal`),
  enforces `0600` permissions on modified config files and backups inside a `0700` directory, and never prints secrets.
- **Integrity:** Confines directory and file opens with `dir_fd`, `O_NOFOLLOW`, `O_NONBLOCK`, and `st_nlink == 1`;
  validates both updated YAML files against SAFO's real loaders (`agentsfile.parse_agents` and `schema.parse_board`)
  before committing; and rolls back both files automatically if either write or post-commit read-back fails.
- **Availability:** Locks config directories with a bounded `flock` wait, leaves existing entries untouched on
  validation failure or no-op re-runs, and prints a copy-paste one-line command when run without authorization.
- **Hardening level chosen:** Proportional cryptographic and OS-boundary authorization (root-owned `approvalbroker`
  socket or hardware-key-signed single-use exact-parameter receipts), plus an interactive owner TTY confirmation path
  with an agent-session speed bump.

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
- `--stage {development,production}` (required): lifecycle stage matching `agentsfile.STAGES`.
- `--gate NAME`: required check run name (default: `"CI green"`).
- `--gate-app-id ID`: optional positive integer GitHub App ID pinning the gate check (for example `15368` for GitHub Actions).
- `--area NAME`: optional `default_area` option name in `board.yaml` (validated against the board's `Area` field options).
- `--config-dir PATH`: directory containing `agents.yaml` and `board.yaml` (default: `$XDG_CONFIG_HOME/safo` or `~/.config/safo`).
- `--agents PATH` / `--board PATH`: explicit overrides for either file path.
- `--backup-dir PATH`: private `0700` directory for `0600` backups (default: `<config-dir>/backups`).
- `--allow-reclassify`: explicitly permit a `data_class` downgrade (still requires owner confirmation or an exact-parameter approval bound to `allow_reclassify: true` and the exact `previous_data_class`).
- `--dry-run`: validate both candidate YAML documents, enforce downgrade guards, and print `diff -u` without modifying disk.
- `--approval-token NONCE`: consume one single-use, exact-parameter hardware-key approval receipt created by `safo repo approve`.
- `--use-broker`: request live exact-parameter authorization over the root-owned `approvalbroker` Unix domain socket (`/run/safo-approval-broker.sock`, verified with `expected_uid=0` and `SO_PEERCRED`).
- `--approval-state-dir PATH`: private `0700` store for single-use receipts and replay logs (default: `~/.local/state/safo/repo-add-approvals`).
- `--approval-ttl SECONDS`: TTL for broker or receipt approvals (`1` to `900`, default `300`).
- `--non-interactive`: never prompt at a terminal; require `--approval-token` or `--use-broker`.
- `--json`: print structured JSON output.

### Mint a single-use hardware-key approval receipt (`safo repo approve`)

When an agent requests onboarding and the root-owned `approvalbroker` service is not installed, the owner can sign a
single-use, exact-parameter receipt at their terminal with an enrolled hardware security key (YubiKey):

```bash
safo repo approve OWNER/REPO --data-class public --stage development --area Core
```

`safo repo approve` displays the exact unified diff and `action_digest`, prompts for terminal confirmation and a
hardware-key touch, verifies the OpenSSH signature against `/etc/safo/model-approval-signers` and
`/etc/safo/model-approval-revoked`, writes the receipt at mode `0600`, and prints the exact one-line
`safo repo add ... --approval-token <nonce>` command.

## Security guarantees

1. **No silent `data_class` downgrade:** Sensitivity order is `sensitive > private > internal > public`. Lowering an
   existing repository's classification (including implicit `private` entries or case-variant slugs) is refused unless
   `--allow-reclassify` is set and explicitly approved.
2. **Exact-parameter, single-use binding:** Both `approvalbroker` requests and hardware-key receipts bind the SHA-256
   digest of the canonical JSON action (`repo`, `data_class`, `stage`, `gate`, `gate_app_id`, `area`, `agents_path`,
   `board_path`, `allow_reclassify`, and `previous_data_class`) plus a bounded TTL (`<= 900s`) and single-use nonce.
   Replayed, expired, or parameter-tampered tokens are rejected fail-closed.
3. **Filesystem confinement and atomic rollback:** Symlinks, hardlinks (`st_nlink != 1`), FIFOs, non-regular files, and
   group- or world-writable config directories or files are refused via `dir_fd` + `O_NOFOLLOW` + `fstat`. Both files
   are backed up at `0600` before either target is replaced; any write error or post-commit loader read-back failure
   automatically rolls back both files to their exact original bytes.
4. **Idempotency:** Re-running with unchanged values performs no writes and creates no backups, while preserving
   existing `area_rules`, `method`, and DLP path policies (`private_paths`, `sensitive_paths`, `public_paths`).

## Portable edition parity

This command has zero hardcoded personal paths, usernames, hostnames, or board IDs. All config, backup, and approval
state paths are configurable via flags and XDG environment variables, so the same module and tests port directly to the
portable edition (SHIT).
