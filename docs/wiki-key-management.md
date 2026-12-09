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

Revoking or removing a key is refused when no usable key remains, unless the authoritative configuration explicitly selects token approval and the root policy permits it. Overrides cannot establish that exception; unreadable configuration fails closed. A usable key is unrevoked, within its validity window, restricted to the model approval namespace, and requires a PIN. Add another key or enable token approval to avoid lockout. To deliberately proceed, supply `--i-understand-lockout` and type `lock out all keys` with terminal input and output. A root policy requiring key approval can prevent token recovery.

Listing and checks are read-only. Each generated change script checks trust path ownership and permissions, validates the lock and backup directory, takes a lock, checks the original digest, verifies a randomly named backup, and atomically replaces the affected trust file. It attempts to restore the backup if a failure follows replacement, restoring and verifying the original mode and owner as well as the contents. Revoke backs up the revocation list; remove and add back up the roster. For a later manual rollback, have the owner review and restore the backup identified in the script, then read back the trust state. Restoring a revocation backup re-enables any affected key and is unsafe for a lost key; prefer enrolling a replacement. Restoring the roster after removal can reintroduce an entry that remains revoked. Restoring it after enrollment removes the new entry. These backups do not undo hardware key creation.

Use `--print-script` to review without applying. The script is passed directly to sudo and never exists as a file, so it cannot be swapped on disk. The command verifies the resulting trust file after sudo exits.

Labels use lowercase letters, digits, dots, underscores and hyphens, begin with a letter or digit, and have at most 64 characters. An explicitly empty label is refused; omit the option to generate one. Revocation follows the fingerprint even if the key is re-enrolled under another label.

Key changes rely on the sudo password and typed confirmation; the hardware key does not protect these changes. A program running as you with passwordless sudo or a live sudo ticket on the same terminal can already do anything as root. The commands refuse passwordless sudo unless you explicitly accept it and type the required phrase. The preflight tests the same shell command used for the update, with empty input. The update script resets its command search path and shell environment before running tools. If no key is held, use the token method when policy permits, or make a root edit following the [recovery guide](key-approval-recovery.md).
