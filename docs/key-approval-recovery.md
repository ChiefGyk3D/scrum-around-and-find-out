# Recover model approval access


The phrase `use the weaker token method` and the terminal requirement are accident rails: a program running as you can supply them through a pseudo-terminal. Until the root policy floor is applied, a program running as you can switch the method by editing the method line in a file the owner account can write. The root-owned policy floor is the barrier against weakening dispatch approval; key changes rely on the sudo password. A reviewed policy command is tracked in SAFO issue 973.
Keep at least two keys on two DIFFERENT physical devices, stored apart. A loss or reset of one device must not lock you out. Replace the example labels in the commands. Run key changes in a real terminal; review the script and confirm it when prompted.

## Interrupted bootstrap cleanup

If bootstrap warns that it left the roster and revocation list, inspect both named paths and their contents before deciding whether to remove them by hand. Check for other links and concurrent writers; preserve any changes that do not belong to the failed bootstrap. Once the owner has verified both files are disposable, remove both together and retry bootstrap. The directory lock coordinates SAFO trust writers, but a non-cooperating root writer can still replace a path between a shell check and unlink; that operation cannot be made atomic by this script.

## One key lost or stolen

1. List the keys and note the lost label and its enrollment date.

   ```sh
   safo approve keys list
   ```

   Expected: the roster shows the label, state and enrollment date, or `unknown` if the date is unavailable.

2. Revoke the lost key, then remove its roster entry.

   ```sh
   safo approve keys revoke lost
   safo approve keys remove lost
   ```

   Expected: each operation reports its verified update. A stolen key still needs its PIN and physical touch to approve; rotate anything it could have approved. Review decision log entries signed by that label since its enrollment date; if the date is unknown, review all available entries for that label.

3. Enroll and inspect a replacement, then check readiness.

   ```sh
   safo approve keys add --label replacement
   safo approve keys list
   safo approve doctor
   ```

   Expected: the replacement appears in the roster and doctor reports its checks; investigate any failures.

## Every key lost or unusable: break glass

Only the owner performs these ROOT and guard-file steps, never an agent. The token method is the weakest method: a forged token can pass. Use it for the minimum time and review everything approved during the window. Removing the policy also temporarily removes its additional gated models; restore it promptly.

1. The owner checks for the root policy. If it exists, back it up without overwriting an earlier backup, compare it, and move it aside. Stop if any command fails.

   ```sh
   sudo sh -c 'set -eu; p=/etc/safo/approval-policy.json; if [ -e "$p" ]; then test ! -e "/etc/safo/recovery-backup"; test ! -e "/etc/safo/recovery-disabled"; cp -p "$p" "/etc/safo/recovery-backup"; cmp "$p" "/etc/safo/recovery-backup"; mv "$p" "/etc/safo/recovery-disabled"; cat "/etc/safo/recovery-backup"; test ! -e "$p"; else echo "No policy floor exists"; fi'
   ```

   Expected: the backup content is printed and the original is absent, or the command reports that no policy floor exists. Do not continue if a disabled copy already exists; inspect it first.

2. Find the effective method. The base defaults to the first file below and the local overlay to the second; an overlay method wins. `SAFO_AGENTS` and `SAFO_AGENTS_LOCAL`, or the corresponding CLI options, override these paths. If overrides are in use, inspect those paths instead. A missing file can make grep report an error; inspect the other result and use doctor to confirm the source.

   ```sh
   grep -n approval_method "$HOME/.config/safo/agents.yaml" "$HOME/.config/safo/agents.local.yaml"
   safo approve doctor
   ```

   Back up the file defining the effective method; if both define it, back up both. Set the shell variables below to the actual paths before running them. Run the backup commands once for each file being backed up; choose a distinct backup name for each. Then select the effective file and its backup in the variables before editing.

   ```sh
   file="$HOME/.config/safo/agents.yaml"
   backup="$HOME/safo-recovery-backup/agents.yaml"
   mkdir -p "$HOME/safo-recovery-backup"
   test ! -e "$backup" && cp -p "$file" "$backup" && cmp "$file" "$backup"
   ```

   Edit the existing `hooks` mapping to set `approval_method: token`; do not add a second mapping. Review the diff and read-back.

   ```sh
   ${EDITOR:-vi} "$file"
   diff -u "$backup" "$file"
   cat "$file"
   ```

   Expected: the diff shows the intended method change (diff exits 1 when files differ), and the read-back shows token under the existing mapping. If neither file defines the method, back up the base and add it to its existing mapping. If a prior backup exists, inspect it before continuing.

3. Use the configured approval token only as needed, with the owner's recorded approval and reason in the dispatch brief. Expected: token approval permits the intended gated dispatch under the existing guard rules.

4. If the roster is absent, and the trust directory is absent or empty, enroll the first key with bootstrap. Otherwise use the normal add command. Enroll a second key and read back the roster.

   ```sh
   safo approve keys add --bootstrap --label newkey
   # For an existing roster instead: safo approve keys add --label newkey
   safo approve keys add --label spare
   safo approve keys list
   ```

   Expected: both new labels appear. An empty or fully revoked roster does not require an existing usable key to add; the trust files must exist and pass the normal safety checks, and the new label and fingerprint must be distinct. Use separate physical devices.

5. Restore the same file from its backup and read it back. If both files were backed up, restore and read back each with its corresponding variables. Then, if step 1 moved a policy, restore it and compare it to the backup.

   ```sh
   cp -p "$backup" "$file"
   cmp "$backup" "$file"
   cat "$file"
   sudo sh -c 'set -eu; p=/etc/safo/approval-policy.json; if [ -e "/etc/safo/recovery-disabled" ]; then test ! -e "$p"; cmp "/etc/safo/recovery-disabled" "/etc/safo/recovery-backup"; mv "/etc/safo/recovery-disabled" "$p"; cmp "$p" "/etc/safo/recovery-backup"; cat "$p"; else echo "No policy was moved; inspect if unexpected"; fi'
   ```

   Expected: each restored file matches its backup; the restored policy matches its backup and is printed, or the command reports no policy was moved. Stop and investigate any unexpected result.

6. Check readiness and review approvals made during the token window.

   ```sh
   safo approve doctor
   ```

   Expected: doctor reports its checks; investigate failures before relying on key approval.

## Forgotten key PIN

1. Follow the key vendor's own reset flow. Source: vendor documentation, read 2026-12-09: a FIDO reset “will also destroy all the U2F and FIDO2 credentials on the YubiKey, whether they are discoverable or not” ([source](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-apps-fido.html)). After reset, every key created on that device is dead. For PIN attempts, see the vendor's documentation for the retry count.
2. List the roster, identify every label on that device, and revoke and remove each one. They otherwise remain listed without a warning. For each label, substitute it for `oldkey`:

   ```sh
   safo approve keys list
   safo approve keys revoke oldkey
   safo approve keys remove oldkey
   safo approve keys add --label fresh
   safo approve keys list
   ```

   Expected: the old label is absent and the fresh label appears. If no usable key remains, follow break glass first; enroll fresh keys on separate devices.

## Forgotten handle-file passphrase

1. The handle file is a pointer to the key on the device. Create a new handle on the same physical device under a new label, then revoke and remove the old label.

   ```sh
   safo approve keys add --label newhandle
   safo approve keys revoke oldhandle
   safo approve keys remove oldhandle
   safo approve keys list
   ```

   Expected: the new label appears and the old label is absent. Enter the new handle passphrase and key PIN when prompted.

## Rehearsal without the live roster

1. The CLI uses fixed trust paths; environment variables do not redirect them. Use a disposable Linux container with its own `/etc`, SAFO installed, sudo, a real terminal, and access to dedicated test devices. Do not bind-mount the live trust or configuration directories. Device passthrough and the vendor reset flow are unverified in this environment; never reset a device carrying real credentials.
2. Inside that container only, create the empty root-owned trust directory and files and verify them:

   ```sh
   sudo install -d -o root -g root -m 0755 /etc/safo
   sudo install -o root -g root -m 0644 /dev/null /etc/safo/model-allowed-signers
   sudo install -o root -g root -m 0644 /dev/null /etc/safo/model-revoked-signers
   sudo ls -l /etc/safo/model-allowed-signers /etc/safo/model-revoked-signers
   ```

   Expected: both empty files belong to root and are not group-writable. Prepare a disposable agents configuration using the [rollout guide](key-approval-apply.md).
3. Enroll two test devices, then rehearse lost-key recovery, break glass, PIN reset only on a dedicated test device, and handle replacement using the numbered commands above. Use distinct fresh labels for each pass. Expected: list and doctor show the isolated roster and diagnostics; no live roster is touched.

   ```sh
   safo approve keys add --label testone
   safo approve keys add --label testtwo
   safo approve keys list
   safo approve doctor
   ```

For signing errors and retry guidance, see [key approval troubleshooting](key-approval.md#signing-failures). After the touch prompt, `invalid format` has several possible causes because it is a catch-all for security-key errors. A verified common cause is the wrong YubiKey (`FIDO_ERR_NO_CREDENTIALS`); `safo approve` now says so.

### Bootstrap partial states

Bootstrap publishes the revocation list first and the roster last. If interrupted between these steps, retry accepts only a safe, empty or comments-only revocation list with no roster. A non-empty or unsafe list requires inspection. After publication begins, a failed bootstrap leaves published paths in place and warns with their names; inspect both before any manual recovery. Before publication, temporary files are removed on failure.

A retry requires basic ACLs on the trust directory and partial revocation list; if ACL inspection fails or an extended ACL exists, inspect and remove the partial revocation list by hand before retrying. All trust writers must take the directory lock. Shell checks cannot fully exclude a root writer that ignores that lock.
