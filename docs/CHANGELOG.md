- Require a fresh enrolled-key signing proof before installing the key policy floor (#973).
- Sync the policy floor replacement and directory before reporting success; roll back on sync failure (#973).
- Keep signing diagnostics streaming while satisfying the type checker (#975).
- Guard streaming signing in approval tests against real key paths.
- Preserve published bootstrap trust files on failure and allow safe recovery from an interrupted initial publication (#943).
- Keep the spare key warning when the enrolled key count is unknown (#973).
- Refuse an approval floor without a usable enrolled key unless the lockout warning is explicitly confirmed (#973).
- Apply the key policy floor with a reviewed command; refuse agent sessions and missing terminals, require a usable key or the lockout phrase, and retain an existing floor (#973).
- Check the exact key update command for passwordless sudo and reset the root script environment (#941).
- Refuse key management changes when either trust path has unsafe components.
- Check method configuration identity and backup safety before replacement.

- Validate key roster changes before generating the update script, and remove the matching PIN directive with its key.
- Preserve and verify trust file mode and owner during key changes and rollback (#941).
- Key change scripts recheck trust paths and protect locks and backups before updating.
- Guard against removing or revoking the last active approval key without token mode or terminal confirmation.
- Prepare reviewed removal of revoked model keys with backup and read-back verification.
- Key lockout checks count only usable approval keys and require authoritative token policy.

- Prepare reviewed model key revocations with backup and read-back verification.
- Clarify dialog selection when terminal streams have no controlling terminal.
- Refuse empty or whitespace-only key approval dialog answers.
- Accept private primary-group writable log directories while rejecting unsafe entries.
- Correct CLI routing for the key gate probe.
- Recognize older local usage records, including calls without a status, while preserving counts-only reporting.
- Isolate key approval tests from machine trust and key paths.
- Isolate in-process guard tests from watchdog timing while retaining deadline coverage.
- Link approval guidance and the changelog from the documentation indexes.
- Restore blocking exit status for every undelivered computed denial.
- Restore the original token-mode dispatch rules and reasons while retaining fail-closed key and policy checks.
- Deny potentially gated dispatches when approval checks or durable consumption fail; key approval blocks in warn mode.
- Reject restored key approvals using a bounded used-nonce log; unsafe logs refuse key approval.
- Add an optional approval policy floor and downgrade alarm.

- Model approval selects either token or key; key decisions record the signer label.

- Key approvals use terminal-confirmed challenges bound to the exact dispatch brief.
- The dispatch guard can consume a single-use signed model approval and records the approval method.
- Deny malformed dispatch events when the approval configuration read times out.
- Resolve approval challenge prefixes before checking the signing key, preserving guidance for ambiguous or missing challenges.
