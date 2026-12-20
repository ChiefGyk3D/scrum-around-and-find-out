# Set up model approval with a hardware key


The phrase `use the weaker token method` and the terminal requirement are accident rails: a program running as you can supply them through a pseudo-terminal. Until the root policy floor is applied, a program running as you can switch the method by editing the method line in a file the owner account can write. The root-owned policy floor is the barrier against weakening dispatch approval; key changes rely on the sudo password. Set it with `safo approve policy --floor key` after reviewing the displayed transaction.

## Guided setup

Run `safo approve setup` in a real terminal to inspect readiness and configure approval. Choose key (or press Enter) to select hardware-key approval; choose token to use the weaker typed-word method. The wizard enrolls the first key and checks that the roster contains a usable key before recording the key method. When offered a spare, answer yes to enroll it now or no to finish. Enroll two keys on two different physical devices and store the spare apart. A safe re-run shows readiness and offers only missing steps; existing keys, roster and configuration are preserved. If input or output is not a terminal, setup changes nothing and prints these commands with explanations for a real terminal:

```
safo approve keys add --bootstrap
safo approve method key
safo approve keys add
safo approve doctor
```

Select hardware-key approval.
Enroll the first key in a new roster.
Enroll a spare on a different physical device.
Check readiness.

Select a different method later with `safo approve method`. A downgrade from key to token requires the downgrade guard's explicit acceptance and terminal confirmation, and a key policy floor cannot be overridden.

Rehearsal checklist:

- Use an isolated HOME: put copies of the agents files in their default configuration location under a temporary home directory. Unset `SAFO_AGENTS` and `SAFO_AGENTS_LOCAL`.
- For root operations, use a throwaway Linux user or container with its own trust directory (unverified).
- Run setup in that environment; setup follows the guard's own configuration. Inspect readiness, re-run setup and check that completed steps are skipped.
- To edit an explicit target instead, run `safo approve method key --file /path/to/agents.yaml` with an absolute path to an existing copy. The method command refuses writes while `SAFO_AGENTS` or `SAFO_AGENTS_LOCAL` is set.


The manual procedure below is the fallback; its scripts remain available. These are owner-operated steps. They modify the trust files and the guard configuration. The token method is the default if access without the key is needed. The key needs a PIN and a touch; enroll at least two keys and keep the spare elsewhere.

1. Enroll the attached security key. Choose an absolute path for its local key handle and set a passphrase when prompted.
   This creates a handle and a public key; the signing secret stays on the hardware. Do not overwrite an existing key.

   ```sh
   ssh-keygen -t ed25519-sk -O verify-required -f "$HOME/.ssh/safo-model-approval"
   ```

2. Create the trust directory and files as root. If either file already exists, preserve it and append the new signer
   through your normal reviewed root edit; do not overwrite the revocation list. Each signer has a unique lowercase
   label containing only letters, digits, dots, underscores and hyphens, beginning with a letter or digit and at most 64 characters. The namespace restriction is required. The files must be regular files owned by root, not writable by group
   or others, and their parent directories must be owned by root or the current user and not writable by others.

   For a first installation, after confirming both files do not exist:

   ```sh
   sudo install -d -o root -g root -m 0755 /etc/safo
   sudo sh -c 'set -C; umask 022; printf "# safo: owner require-pin\nowner namespaces=\"safo-model-approval-v1\" " > /etc/safo/model-allowed-signers'
   sudo sh -c 'cat "$1" >> /etc/safo/model-allowed-signers' sh "$HOME/.ssh/safo-model-approval.pub"
   sudo sh -c 'set -C; umask 022; : > /etc/safo/model-revoked-signers'
   sudo chown root:root /etc/safo/model-allowed-signers /etc/safo/model-revoked-signers
   sudo chmod 0644 /etc/safo/model-allowed-signers /etc/safo/model-revoked-signers
   sudo ls -l /etc/safo/model-allowed-signers /etc/safo/model-revoked-signers
   sudo cat /etc/safo/model-allowed-signers /etc/safo/model-revoked-signers
   ```

   Each enrolled key must have its own `require-pin` directive. Enroll a second key with its own unique label and a second namespace-restricted public key line in the same roster. To revoke one key while retaining the other, add its public key or SHA256 fingerprint to the revocation file with a reviewed root edit. An empty
   revocation file is valid; a missing or unreadable file refuses key approval.

3. Apply the optional root-owned policy floor using [Step 3: Optional root-owned policy](#step-3-optional-root-owned-policy). Once the key is enrolled and tested, back up the guard configuration.
   Add the
   following under the existing `hooks` mapping, replacing any existing `approval_method` entry; do not create a
   second `hooks` mapping. The token method is the default when the entry is absent.

   ```sh
   mkdir -p "$HOME/safo-config-backup"
   cp -p "$HOME/.config/safo/agents.yaml" "$HOME/safo-config-backup/agents.yaml"
   ```

   ```diff
    hooks:
   +  approval_method: key
   ```

   To opt in to token access without a key, the owner may instead set:

   ```yaml
   approval_method: token
   ```

   A token pass is the weaker method: a forged token can pass when enabled.

   After the owner applies the edit, read it back:

   ```sh
   cat "$HOME/.config/safo/agents.yaml"
   ```

4. In the terminal used to approve, point SAFO at the absolute path of the key handle and issue the approval:

   ```sh
   export SAFO_APPROVAL_KEY="$HOME/.ssh/safo-model-approval"
   safo approve --list
   safo approve CHALLENGE_ID
   ```

   The list shows only the ID, model, digest prefix and time remaining. The confirmation shows the excerpt and issue line; compare
   the digest prefix with the denial, confirm and type a reason. Enter the PIN and touch the key when prompted. The command prints an identifier, model and expiry, not the reason.
   The signed canonical text binds the model, expiry, nonce and reason digest, with a maximum 15-minute lifetime. One
   matching gated dispatch consumes it; it is bound to the exact brief. Verification or storage failure refuses
   key approval for gated models. Ungated work is unaffected, and the token remains available if enabled.


## Graphical prompts

The approval command uses terminal signing prompts when a controlling terminal is available. Use `--gui` to force the dialog, or `--no-gui` to require terminal prompts. When input and output are terminals but there is no controlling terminal, the default uses the dialog if available. Confirmation and the reason stay in the terminal. Read the dialog prompt and context before entering a PIN or passphrase.

With neither flag, a controlling terminal selects terminal prompts; without one, a usable dialog is required, provided input and output are terminals. `--gui` requires a usable dialog even with a terminal. `--no-gui` requires a controlling terminal. The flags cannot be combined; a missing required path fails closed.

On Linux, install the `zenity` or `kdialog` package using your distribution package manager and start a graphical session; SAFO checks for zenity first. macOS uses its native dialog without an extra package. Windows support is second class and best effort: make PowerShell available, start an interactive session, and test the helper; it may be unavailable.

To test the dialog without signing or approving anything, run `safo-askpass --selftest` from your own terminal. The dialog is labelled as a test; enter no secret. It prints only `ok` or `cancelled`.

Failures use these fixed messages and refuse approval:

- `Dialog helper unavailable; run in a terminal with --no-gui.`: the checked helper is missing or unusable.
- `Dialog backend unavailable; install zenity or kdialog, or run in a terminal with --no-gui.`: no supported dialog backend was found.
- `Graphical display unavailable; run in a terminal with --no-gui.`: the graphical display is unavailable.
- `Terminal unavailable; run in a terminal with --no-gui.`: a required controlling terminal is unavailable.
- `Choose --gui or --no-gui; run in a terminal with --no-gui.`: both flags were selected.
- `SAFO askpass failed.`: the helper was cancelled or failed.

## Step 3: Optional root-owned policy

The optional policy requires key approval as a floor that user configuration cannot weaken.
Enroll and test a key first. The owner can create the floor in a terminal:

```sh
safo approve policy --floor key
```

Before displaying the transaction, the command asks an enrolled key to sign a fresh readiness message; enter the PIN and touch the key. It verifies the signature against the roster and discards the proof without creating an approval. A failed proof prevents installation; the explicit lockout override requires its typed phrase. The command displays the transaction and asks for confirmation before the sudo preflight and apply. The policy directory must already exist with root ownership and mode 755. The transaction checks that the policy is still absent, creates it atomically, verifies its contents and metadata, and removes it if its read-back fails. The command then checks the policy again using the policy reader. An existing key floor is left unchanged; an invalid policy is refused. Use `--print-script` to review the transaction without applying it.

Change note (#973): the owner can apply the initial key floor from the terminal with a guarded transaction.


## Residual risks

A same-user attacker who can edit the SAFO configuration or the gated-agent definitions can weaken the gate. The
guarantee depends on guard files being protected by the hooks and by file ownership. The optional root-owned policy source protects its configured floor and additional models. Deleting a consumed marker can permit replay only for the same brief within the
approval lifetime. The owner must compare the challenge digest prefix in the terminal with the one in the session's
denial message before approving. Software keys are refused.

A Qt display error followed by `incorrect passphrase supplied` can result when piped signing input makes OpenSSH select askpass despite a controlling terminal. SAFO now forces terminal prompting with `SSH_ASKPASS_REQUIRE=never` and removes `SSH_ASKPASS` in that case.

The signing key is selected in order: `--key`, `SAFO_APPROVAL_KEY`, then `hooks.approval_key_file`. The `safo approve --list` command needs no key. With none of them set, `safo approve CHALLENGE_ID` tries each enrolled, unrevoked key that has a local handle until one signs (see docs/key-approval.md).

## Add another key

Run `safo approve keys add --label backup` in a terminal, review the displayed script, and type yes to apply it. The script backs up the roster and restores it if read-back fails. Run `safo approve keys add --check backup` afterwards. The roster enforces PIN verification; enrollment cannot prove the handle creation setting.

## Lost or stolen key

Use `safo approve keys list` to inspect the roster. Revoke the lost key with `safo approve keys revoke LABEL`, then remove it with `safo approve keys remove LABEL`, add a replacement with `safo approve keys add --label replacement`, and run `safo approve keys list` to read it back. Review each displayed script in a real terminal and type yes to apply it; run the corresponding check after each change. Each script backs up its affected trust file and attempts restoration on failure. For later rollback and its consequences, see [key management](wiki-key-management.md).

The last active key is protected in key mode. Add another key or enable token approval to avoid lockout; a root policy can require key approval. To proceed deliberately, use `--i-understand-lockout` and type `lock out all keys` with terminal input and output.

Use `--print-script` to review without applying. For add, pass `--key PATH` for an existing handle and its public key; print-only enrollment never creates a handle or contacts the hardware. Create a handle first with `keys add` if needed. Removal also removes every PIN directive for the removed label. The script is passed directly to sudo and never exists as a file, so it cannot be swapped on disk. The command verifies the resulting trust file after sudo exits.

Key changes rely on the sudo password and typed confirmation; the hardware key does not protect these changes. A program running as you with passwordless sudo or a live sudo ticket on the same terminal can already do anything as root. The commands refuse passwordless sudo unless you explicitly accept it and type the required phrase. The preflight tests the same shell command used for the update, with empty input. The update script resets its command search path and shell environment before running tools. If no key is held, use the token method when policy permits, or make a root edit following the [recovery guide](key-approval-apply.md).

For key management, every component from the filesystem root to the trust directory is a real directory owned by root and not writable by group or others. The roster and revocation list are root-owned regular files; the lock is a root-owned regular file and the backup directory is a root-owned directory. None may be links. This is stricter than the verifier's own trust-path rule: an owner-writable parent lets a same-user program delete or replace the trust files without sudo. On an unusual layout the commands refuse at the preflight, and the message names the component; the later script also refuses unsafe paths. The backup uses a random name and checks the digest of the copy against the digest of the roster.

Initial enrollment uses `safo approve keys add --bootstrap`. It requires an
absent or empty trust directory and refuses existing trust files, including
links. The generated script checks the parent path, creates the roster and an
empty revocation list, and checks their contents and permissions. On failure it
removes files it created and preserves a pre-existing empty directory.

The policy transaction syncs the replacement and its directory before reporting a verified read-back. A sync failure stops the transaction and triggers rollback.
