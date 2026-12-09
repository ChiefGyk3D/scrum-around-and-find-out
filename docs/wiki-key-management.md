# Manage model approval keys

Enroll at least two hardware keys and keep the spare elsewhere. Use `list` to inspect labels, fingerprints and revocation state. Use `add` to enroll a replacement or spare, `revoke` to disable a lost key, and `remove` to remove a revoked key from the roster. Replace the example labels with your own.

The list columns are `LABEL FINGERPRINT STATE ENROLLED`. The last column shows the date only for an exact `enrolled YYYY-MM-DD` comment with a valid calendar date; all other comments show `unknown`.

```sh
safo approve keys list
safo approve keys add --label replacement
safo approve keys add --check replacement
safo approve keys revoke lost
safo approve keys revoke --check lost
safo approve keys remove lost
safo approve keys remove --check lost
safo approve keys revoke lost --i-understand-lockout
safo approve keys remove lost --i-understand-lockout
```

For a lost or stolen key, revoke it first, remove it second, add the replacement third, then run `safo approve keys list` to read back the result. For each change, review the displayed script in a real terminal and type yes to apply it; use the corresponding check afterwards. Enrollment also prompts for a hardware key and PIN in the terminal.

If key approval is selected, revoking or removing the last active key is refused. Add another key or enable token approval to avoid lockout. To deliberately proceed, supply `--i-understand-lockout` and type `lock out all keys` with terminal input and output. A root policy requiring key approval can prevent token recovery.

Listing and checks are read-only. Each generated change script backs up the affected trust file and attempts to restore that backup on failure after the backup is made. Revoke backs up the revocation list; remove and add back up the roster. For a later manual rollback, have the owner review and restore the backup identified in the script, then read back the trust state. Restoring a revocation backup re-enables any affected key and is unsafe for a lost key; prefer enrolling a replacement. Restoring the roster after removal can reintroduce an entry that remains revoked. Restoring it after enrollment removes the new entry. These backups do not undo hardware key creation.

Use `--print-script` to review without applying. The script is passed directly to sudo and never exists as a file, so it cannot be swapped on disk. The command verifies the resulting trust file after sudo exits.
