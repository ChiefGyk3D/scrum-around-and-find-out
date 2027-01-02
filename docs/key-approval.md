# Hardware-key model approval design


The phrase `use the weaker token method` and the terminal requirement are accident rails: a program running as you can supply them through a pseudo-terminal. Until the root policy floor is applied, a program running as you can switch the method by editing the method line in a file the owner account can write. The root-owned policy floor is the barrier against weakening dispatch approval; key changes rely on the sudo password. Set it with `safo approve policy --floor key`.

## Guided setup

See the [hardware key guide](hardware-keys.md) for help choosing a FIDO2 key and a spare, including the risks of using token approval without a key.

Run `safo approve setup` without options in a real terminal to inspect readiness and configure approval. Choose key (or press Enter) to select hardware-key approval; choose token to use the weaker typed-word method. The wizard checks for a usable roster key with a matching local public key and a usable private handle file before recording the key method; an explicitly configured public path can be used with an agent. If none is present, it offers enrollment into the existing roster or bootstraps a new roster. When offered a spare, answer yes to enroll it now or no to finish. Enroll two keys on two different physical devices and store the spare apart. A safe re-run shows readiness and offers only missing steps; existing keys, roster and configuration are preserved. If input or output is not a terminal, setup changes nothing and prints these commands with explanations for a real terminal:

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

The policy command checks basic access control lists on the policy directory, its ancestors, and any existing policy before proceeding. Extended or default entries, unavailable access control list tools, and multiple links to a policy cause it to refuse. The privileged transaction repeats these checks and verifies the replacement before reporting success.

The configuration directory belongs to the owner's account. A process able to rename files there can already delete or overwrite the configuration. After a successful edit, cleanup checks the displaced copy's digest before removing it; this is a best-effort safeguard for unrelated files, not a security boundary, because a rename can occur between the check and removal. The typed phrase helps prevent accidents. To protect against weakening the approval method, use the root-owned policy floor set by `safo approve policy --floor key`.

Rehearsal checklist:

- Use an isolated HOME: put copies of the agents files in their default configuration location under a temporary home directory. Unset `SAFO_AGENTS` and `SAFO_AGENTS_LOCAL`.
- For root operations, use a throwaway Linux user or container with its own trust directory (unverified).
- Run setup in that environment; setup follows the guard's own configuration. Inspect readiness, re-run setup and check that completed steps are skipped.
- To edit an explicit target instead, run `safo approve method key --file /path/to/agents.yaml` with an absolute path to an existing copy. The method command refuses writes while `SAFO_AGENTS` or `SAFO_AGENTS_LOCAL` is set.


Issue #913 · Challenge-response binding for gated dispatches.

## Scope and trust

An approval authorizes one dispatch of one gated model. The guard writes a pending challenge for the exact brief and model. The owner lists pending challenges with `safo approve --list` (16-character ID, model, digest prefix and the time remaining), then starts `safo approve CHALLENGE_ID` with both input and output on a real terminal, reviews the excerpt and issue, confirms, enters a reason, and touches an enrolled hardware key. Challenge IDs may be longer prefixes when needed to identify a unique pending brief; prefixes shorter than 12 characters are refused. Challenges expire after 15 minutes, including during signing. Set `SAFO_APPROVAL_KEY` to the absolute path of the signing key before running it. The command prints only the approval ID, model and expiry after signing. It never prints or logs a signature or secret. The private key remains on the authenticator. PIN entry follows the
key's enrolled policy.

The same account can write the approval state and run the command. File
permissions do not distinguish the owner from a model running under that
account: the security boundary is the hardware signature and its required
physical touch, not the state directory. A malicious process may delete state,
request a touch, or alter the terminal; the owner must inspect what is being
approved. This design does not protect against a compromised terminal or an
owner tricked into touching the key.

The command stores approvals under the SAFO state directory in `model-approvals`. The signed record binds the digest of the exact brief and model.

When the agents configuration is loaded, its approval settings decide which known models are gated, including Opus. The root-owned policy can add gated models and cannot be edited by the user. When configuration or dispatch checks fail, potentially gated models are denied. Missing, inherited, unknown and Opus models are potentially gated; a readable root policy can gate additional models. Only the Sonnet and Haiku aliases and their numeric versioned model names retain the visible degraded allow unless that policy gates them. Other names are potentially gated.

## Change log

- Narrowed unavailable-approval denials to potentially gated models; clearly ungated models keep the degraded allow.

## Prompt helper

The `safo-askpass` helper supplies hidden PIN and passphrase prompts during key approval. Its dialog shows the prompt, model, brief digest prefix and expiry. It displays the prompt and supplied context in bounded text; the owner must read both before entering a secret because a same-user process can request a prompt. The helper should run only from the owner's own command. On Linux it selects zenity then kdialog, falling back to a terminal when available. macOS uses its native dialog, then a terminal. Windows support is second class and best effort through PowerShell; it may be unavailable.

## Supported platforms

Confirmation and reason require terminal input and output on every platform. The macOS and Windows rows remain unverified.

| Platform | Passphrase and PIN prompt | Confirmation and reason | Status | How verified |
| --- | --- | --- | --- | --- |
| Linux desktop with a terminal | Terminal; `SSH_ASKPASS_REQUIRE=never` | Terminal | verified 2026-12-08, OpenSSH_10.6p2, hardware key, terminal prompts | Owner recorded a run with a hardware key |
| Linux desktop dialog with `--gui` | zenity first, then kdialog; needs `DISPLAY` or `WAYLAND_DISPLAY`; any desktop where zenity or kdialog runs | Terminal | unverified | Awaiting a recorded run |
| Linux without a display | Terminal only; `--gui` reports: Graphical display unavailable; run in a terminal with --no-gui. | Terminal | unverified | Awaiting a recorded run |
| macOS terminal | Terminal; `SSH_ASKPASS_REQUIRE=never` | Terminal | unverified | Awaiting a recorded run |
| macOS dialog | osascript | Terminal | unverified | Awaiting a recorded run |
| Windows | PowerShell dialog backend exists but is untested | The signing flow cannot meet its terminal requirement | unverified | Not expected to work until a Windows terminal check exists |

Security keys require an OpenSSH build with security-key support. Some operating-system builds of OpenSSH lack it; `ssh-keygen -t ed25519-sk` failing with an unsupported-key-type error is the sign (unverified against vendor documentation).

A row becomes verified only after a recorded run with the date.

### How to verify a platform

Run the support probe using a throwaway path in a new empty temporary directory, then inspect the command help and list pending challenges read-only:

```sh
probe_dir=$(mktemp -d)
ssh-keygen -t ed25519-sk -f "$probe_dir/probe"
safo approve --help
safo approve --list
```

Key listing arrives with the key management commands.

The probe creates key files in the temporary directory if successful. Record the date, tool and version, hardware key, and prompt path for a completed platform run.

## Signed record and verifier

Use the existing canonical JSON function: sorted keys, no whitespace and ASCII
encoding. The strict JSON loader rejects duplicate keys and malformed input;
the parser accepts an exact, versioned field set and requires re-encoding to
equal the verified text byte for byte. Bound sizes and types before parsing.
The record contains:

- version and purpose `safo-model-approval-v1`;
- normalized, exact model and SHA-256 digest of the canonical pair of model and exact brief;
- SHA-256 digest of the exact UTF-8 reason; the reason itself need not be stored;
- creation and expiry times in UTC, with `created < expiry <= created + 15
  minutes`; and
- a cryptographically random nonce generated independently for each approval.

The command uses the existing signing helper and `ssh-keygen -Y sign` with the
constant namespace `safo-model-approval-v1`. The guard verifies those exact
canonical bytes with the existing verifier, the allowed-signers file and the
required revocation list. Only enrolled `sk-ed25519` or `sk-ecdsa` keys with a
verified user-presence flag are accepted; apply the enrolled PIN requirement
and never enable the software-key opt-in. The record contains no principal. Use a bounded verifier timeout and
refuse all verifier errors.

Enrollment uses a separate allowed-signers file for each purpose. Model approval
entries bind the model approval namespace; broker entries bind the broker
namespace. Enrolling a key for the broker does not let it approve models. A broker signature,
dry-run signature, or approval for another purpose must never verify here. Do
not change the broker's trust policy as a side effect.

## State and consumption

Store signed records under an owner-only directory in the SAFO state directory:
directories mode 0700, files mode 0600. Traverse and open relative to verified
directory descriptors, without following symlinks; check ownership, type,
permissions and link count, and reject hard links. Publish a complete record
atomically after signing; reject partial, oversized or unreadable records. No
signature or reason is written to the decision log.

For a gated dispatch, compare the model and brief digest,
validate the time window and signature, then atomically consume the nonce
before allowing the dispatch. Concurrent guards must serialize the check and
consume so exactly one succeeds; persist the consumed marker before allowing,
and fail closed on any lock, write or durability failure. A crash after
consumption may require a new approval. Keep consumed markers at least through
the record's expiry; reject a reused nonce even if its signed file is copied
back. A separate bounded used-nonce log also rejects a restored record when its consumed marker is removed. An unsafe log refuses key approvals. The log rotates when full; older entries then rely on consumed markers. Restoring an older state snapshot or an attacker with the same account
who can rewrite the whole store can erase that history: filesystem state alone
cannot provide rollback-resistant replay protection. Addressing that requires an
independent trusted monotonic store; do not claim this design prevents it.

## Guard and configuration

`hooks.approval_method` may explicitly select `token` or `key`. When omitted, an enrolled, unrevoked hardware key selects `key`; otherwise it selects `token`. An unreadable configured roster fails closed. Token mode keeps the existing token behavior and does not create challenges. Key mode requires a signed challenge and the token grants no exception, including for unknown models. A valid key approval is consumed only at the final allow; the decision log records the method and signer label. Verification failures refuse gated work. Set `hooks.approval_key_file` to an absolute signing key path or pass `--key PATH` to the approval command; the guard does not read the key file.

In key mode, missing and unknown models are denied even when the guard is set to warn, without creating a challenge. A key approval cannot match an unknown model, regardless of the brief digest; specify a recognized model instead.

For a malformed dispatch event, a timed-out approval configuration read denies the dispatch.

## Refusals

All messages are plain and omit signature material. A token may still authorize
when explicitly enabled; the following are key-method refusals, and deny a
gated dispatch when no enabled alternative succeeds.

| Condition | Reason shown |
| --- | --- |
| No enrolled key | No approval key is enrolled; enroll one or use an enabled alternative. |
| Expired | Approval expired; request a fresh approval. |
| Replayed | Approval was already used; request a fresh approval. |
| Wrong model | Approval is for another model; request a fresh approval. |
| Revoked key | Approval key is revoked; use an enrolled key. |
| Oversized dispatch | A dispatch or unknown tool is denied when key enforcement applies; other tools retain the degraded behavior. |
| Contended store lock | Approval state is unavailable after a bounded wait; no key approval was accepted. |
| Unreadable state | Approval state is unavailable; no key approval was accepted. |
| Verifier timeout | Approval verification timed out; no key approval was accepted. |

Malformed records, future creation times and other
verification errors also deny with a plain reason. Ungated work never consults
this path. Reject future creation times beyond a small explicit skew allowance;
never extend expiry for skew. Clock rollback can otherwise make expired records
appear valid: fail closed on detected rollback and document that detecting a
rollback across restored state needs an independent trusted clock or store.

## Threats and delivery

A forged token can pass while the weaker token method is enabled; remove that
method to require a hardware signature. A model can write an approval file but
cannot create a valid hardware signature without a touch. A stolen signed file
is bound to the model, expiry, reason digest and nonce, expires quickly and is
single use subject to the state rollback limitation above. Clock skew can cause
legitimate refusals; it must not lengthen the signed lifetime.

- **A:** purpose-aware verifier, strict record and atomic store, including
  concurrency, crash, replay and trust-boundary tests.
- **B:** terminal-only `safo approve` command and hardware signing flow implemented.
- **C:** guard wiring, method configuration and decision logging, with gated
  failure and ungated availability tests.
- **D:** user documentation and a reviewable live-configuration diff; applying
  guard configuration remains a separate owner-authorized action.


## Residual risks

A same-user process can stop or kill the guard with SIGSTOP or SIGKILL. This produces no decision and the host proceeds; the guard cannot close this gap. A host-enforced blocking timeout or a protected component such as the central broker (SAFO #294) is needed.

A same-user attacker who can edit the SAFO configuration or the gated-agent definitions can weaken the gate. The
guarantee depends on guard files being protected by the hooks and by file ownership. The optional root-owned policy source protects its configured floor and additional models. Deleting a consumed marker can permit replay only for the same brief within the
approval lifetime. The owner must compare the challenge digest prefix in the terminal with the one in the session's
denial message before approving. Software keys are refused.

If recording consumption fails, the dispatch is denied. The marker may already exist, so the approval is spent and a fresh approval is needed. Key approval blocks in warn mode too; token approval keeps warn mode behavior. When an approval check is unavailable, potentially gated dispatches are denied.

A terminal check (`isatty`) does not authenticate the owner. Hardware touch and checking the displayed digest provide
that boundary. A wall-clock rollback can revalidate an unexpired approval only if replay state is also reset. A
same-user replacement of the whole state tree defeats replay history. Without the root-owned policy file, a same-user
attacker can switch the method or un-gate a model. The policy file is the control; installing it is the owner’s step
and agents never do it. Closing these remaining items needs a privileged component such as a central broker (SAFO #294).

A malformed event is denied when enforcement applies regardless of its tool prefix; a healthy host does not send malformed events. For oversized events, timeouts and unexpected failures, the guard checks the first 4096 bytes. For oversized events this leaves a residual risk: the host builds the top-level keys while a model controls only the tool input contents. An Agent or Task event, or one whose tool cannot be identified, is denied if key enforcement applies, the policy is invalid, or enforcement cannot be determined; the configuration read has a 2 s budget and a timeout fails closed. Clearly identified other tools retain their diagnostic; token mode with a valid or absent policy retains its diagnostic.

If the agents configuration cannot be read, its explicit key method cannot be honored; an enrolled key or the root policy keeps enforcement on.

For a potentially gated dispatch, an invalid policy always denies. With an absent or valid policy, key mode allows only a matching key approval and otherwise denies in both modes; token mode allows a matching token and otherwise warns in warn mode or denies in block mode. Dispatches that are not potentially gated are unaffected by this approval gate.

With a valid or absent policy, token mode preserves the original dispatch rules and reasons. An invalid policy adds `approval-unavailable`; key mode adds `approval-required` when no key approval is consumed. Both rules block in warn and block modes.

For potentially gated dispatches, signature verification shares a deadline within the guard budget. The verifier timeout is capped by the remaining budget; a timeout denies the dispatch.

A whole-run watchdog fires only when no decision is reached by its deadline. A stalled filesystem or policy read denies all Agent and Task dispatches until it clears, including in token mode; the watchdog flushes the denial and exits with status 0 after delivery. If another thread already claimed the decision, the watchdog leaves delivery and exit to that thread. Other tools receive nothing from the watchdog. Per-call time bounds remain in place.

When the dialog is selected for signing SAFO sets `SSH_ASKPASS` to the checked helper, `SSH_ASKPASS_REQUIRE` to `force`, and `SAFO_ASKPASS_CONTEXT` to the model, digest prefix and expiry. Confirmation and the reason remain in the terminal. With a controlling terminal, SAFO sets `SSH_ASKPASS_REQUIRE=never` and removes `SSH_ASKPASS`, keeping the prompt on the terminal. Previously, piped signing input could trigger a Qt error followed by `incorrect passphrase supplied`: OpenSSH selected askpass even with a controlling terminal. With terminal input and output, the default uses a controlling terminal when available and otherwise selects the dialog; `--gui` forces the dialog and `--no-gui` requires a controlling terminal. If the required prompt path is unavailable, approval gives a fixed message identifying the cause and how to proceed in a terminal or install a dialog backend. Cancellation, an empty or whitespace-only answer, or helper failure reports “SAFO askpass failed.” Signing and verification failures refuse gated approval; ungated work remains available.

The signing key is selected in order: `--key`, `SAFO_APPROVAL_KEY`, then `hooks.approval_key_file`. Supply an absolute private key path with its adjacent public key, or an absolute public key path when the private key is available through the agent. The selected file must be a readable regular file owned by the current user. Listing and resolving challenge prefixes need no key; a unique challenge requires a valid key before the confirmation prompt. When none of the three names a key, `safo approve` scans: it tries every enrolled, unrevoked key that has a local handle (`~/.ssh/safo-model-approval*`) in roster order and signs with the first one the attached token can sign; the reason and confirmation are asked once, PIN and touch once per attempt. A key named by any of the three is never replaced by a scan: if it fails, only its failure is reported. A revoked, expired or unreadable key is skipped and named. If none signs, the command exits non-zero naming every key tried and why, and writes no approval. The verifier checks the signature against the roster, so which key signed does not matter. Each signature is verified against the roster key it was selected for before any approval is written; a mismatch counts as that key failing and the scan moves on. Every matching handle of a key is tried in name order; a handle with no private file beside it (a key held by ssh-agent) is used by its public path, as `--key` does. Residual: a same-user writer to `~/.ssh` can swap a handle for another file between the check and ssh-keygen opening it, making one signing attempt use that file; the signature must still verify against the enrolled key, so no approval for a different key can be written. Residual: an explicitly empty `hooks.approval_key_file` in the config file is treated as unset (the schema cannot tell the two apart), so it does not block the scan; an empty `--key` or `SAFO_APPROVAL_KEY` does.

Approval tests isolate trust paths and reject access to machine trust and key locations.

Removing or revoking a key requires confirmation if no currently usable approval key would remain, unless the authoritative configuration explicitly selects token approval and the root policy permits it. An unreadable authoritative configuration fails closed. A usable key must be unrevoked, within its validity window, bound to the model approval namespace, and require a PIN. Configuration overrides cannot establish the token exception. Enable token approval or add another key to recover. To deliberately proceed, pass `--i-understand-lockout` and type `lock out all keys` at a terminal; input and output must both be terminals. When the method is omitted, the existing enrollment-sensitive default applies.

## Key management

Use `safo approve keys list` to inspect the roster, `safo approve keys add` to enroll a key, `safo approve keys revoke` to disable one, and `safo approve keys remove` to remove a revoked entry. Enroll at least two keys and keep the spare elsewhere. For a lost or stolen key, revoke first, remove second, add a replacement third, then list the keys to read them back. Review the concise change summary (target file, key label and fingerprint, backup directory, and expected SHA-256 digest) in a real terminal and type yes to apply it, or pass `--print-script` to inspect the full sudo update script before applying. The scripts use a lock and a digest precondition, save a copy in a backup directory, and replace the trust file atomically. They attempt atomic restoration on a failed read-back; see [key management](wiki-key-management.md) for each rollback and the lockout procedure.

Before preparing a key change or printing its script, the command checks both trust files and every component from the filesystem root: components must be owned by root, must not be writable by group or others, and must not be symbolic links. Directories and files must have the expected types. A failed check names the first unsafe component and refuses the change.

Use `--print-script` to review without applying. For add, pass `--key PATH` for an existing handle and its public key; print-only enrollment never creates a handle or contacts the hardware. Create a handle first with `keys add` if needed. Removal also removes every PIN directive for the removed label. The script is passed directly to sudo and never exists as a file, so it cannot be swapped on disk. The command verifies the resulting trust file after sudo exits.

Key changes rely on the sudo password and typed confirmation; the hardware key does not protect these changes. A program running as you with passwordless sudo or a live sudo ticket on the same terminal can already do anything as root. The commands refuse passwordless sudo unless you explicitly accept it and type the required phrase. The preflight tests the same shell command used for the update, with empty input. The update script resets its command search path and shell environment before running tools. If no key is held, use the token method when policy permits, or make a root edit following the [recovery guide](key-approval-recovery.md).

For key management, every component from the filesystem root to the trust directory is a real directory owned by root and not writable by group or others. The roster and revocation list are root-owned regular files; the lock is a root-owned regular file and the backup directory is a root-owned directory. None may be links. This is stricter than the verifier's own trust-path rule: an owner-writable parent lets a same-user program delete or replace the trust files without sudo. On an unusual layout the commands refuse at the preflight, and the message names the component; the later script also refuses unsafe paths. The backup uses a random name and checks the digest of the copy against the digest of the roster.

Run `safo approve doctor` to check key readiness, trust paths, policy and local recovery guidance. It identifies the configured method source and counts usable roster keys with local private handles and matching public keys (or an explicitly configured agent-backed public path); no local usable handle is a failure. It reports warnings without failing and returns nonzero for failures.

## Recovery

See the [recovery guide](key-approval-recovery.md) for lost or unavailable keys.

Use `safo approve method` to report the effective method and its source. Set `key` or `token` to update the winning configuration, or use `--check` to preview. Switching from key to token with enrolled keys requires `--accept-weaker` and the exact terminal confirmation; a key policy floor cannot be overridden. The command saves a digest-verified backup, prints the original digest, and verifies the atomic replacement. See the recovery guide for policy recovery.

When no file sets the method, the command creates the local overlay beside the selected base file. An explicit local override takes precedence. Existing comments and line endings are retained.

For initial enrollment on a machine without a trust roster or revocation list,
run `safo approve keys add --bootstrap`. The trust directory must be absent or
empty, and its parent path must have safe ownership and permissions. The command
creates both trust files and verifies them after enrollment. Use `--label` and
`--key` to choose a label and handle; `--print-script` requires an existing
handle. Later enrollments use `safo approve keys add` without bootstrap.
By default, `safo approve keys add` creates the local key handle with an empty
handle passphrase (`-N ""`) because `-O verify-required` already enforces the
hardware FIDO2 PIN and physical touch. Pass `--passphrase` to opt in to a
separate passphrase on the local key handle file.

When multiple enrolled keys are present and no explicit `--key` or
`SAFO_APPROVAL_KEY` is set, `safo approve` uses a bounded read-only
`ykman list --serials` check (1 second timeout) to prioritize any enrolled
candidate whose label contains a matching `-NNN-` or `-NNN` serial suffix
token. Full serial numbers are never stored or logged, and missing or failing
`ykman` falls back cleanly. If auto-detect narrows attached keys to one
enrolled candidate, that key is tried first without an extra prompt. When two
or more enrolled keys remain ambiguous at an interactive terminal, `safo approve`
shows a quick-pick menu (number + Enter, or Enter for default) with the last-used enrolled key label
(stored as a non-authoritative hint in `$XDG_STATE_HOME/safo/last-approval-key`,
mode 0600) highlighted as the Enter default. Ordering is purely a UI hint:
every signature still verifies against `/etc/safo/model-allowed-signers` with
hardware user presence and `verify-required`.

The method report notes environment overrides. Changing the method refuses them unless `--file PATH` explicitly selects an existing absolute regular file. The local override file in the home config directory is checked with the selected base; preview with `--check`.

Method edits lock the configuration directory and preserve a concurrent change if verification fails, reporting the backup location.

Method edits check the configuration file and its parent for identity changes before replacement. The backup directory must be a private directory owned by the current user; each exclusive backup is checked against the original digest.

Method edits take an advisory lock and check the original digest immediately before replacement. On a failed read-back, they restore the backup only if the live file still matches the attempted update; otherwise they leave the concurrent change in place. The backup directory must be a real directory owned by the current user with mode 0700, and the exclusive backup is checked against the original digest.

Existing method files use an atomic exchange to detect a concurrent edit. Before exchange, the temporary name must still identify the open regular file with one link; after exchange, the live name and content are verified against that file. Reconciliation makes at most three further exchanges; if edits continue, both copies are kept and the other copy’s location is reported. If exchange is unavailable, the command fails closed; use `--allow-unlocked-replace` to explicitly permit replacement with a warning that a concurrent edit could be lost.

An internal method write without the identity and digest needed to guard an existing configuration is refused.

If syncing the directory fails after a method update, the command reports `written, but syncing the directory failed` with the error name and asks you to check the file. The change is in place but durability is not confirmed; the backup is kept.

The `safo approve policy --floor key --print-script` command prints the policy transaction for review. Run `safo approve policy --floor key` to review and apply it.

Applying the key policy floor requires an enrolled key with a usable local private handle. At a terminal, the command asks the key to sign a fresh readiness message; enter the PIN and touch the key. It verifies the signature against the roster and discards the proof without creating an approval. A failed proof prevents installation. The installer revalidates the trust roster and revocation list under the directory lock before replacing the policy. Review with `--check` or `--print-script` without signing. To override this check, pass `--i-understand-lockout` and type the displayed lockout phrase; every gated dispatch may be denied until root removes the policy. Enroll a spare on a separate device before applying the floor.
### Signing failures

The signing tool's error output remains visible, including its touch prompt. After a failed attempt, the command reports whether the challenge can be retried or needs replacing.

- **Couldn't sign message: invalid format** after a touch prompt has several possible causes: OpenSSH uses it as a catch-all for security-key errors. A verified common cause is that the attached YubiKey does not hold the selected key file; the log shows `FIDO_ERR_NO_CREDENTIALS`, and `safo approve` identifies that pattern. Unplug other keys, attach the one that created the roster key, and retry. Run `safo approve doctor` to list enrolled labels. Doctor cannot identify the physical token for a key; run a sign test per key with one token attached.
- A device-not-found error calls for connecting the key.
- A user-presence or timeout error means the key was not touched in time.
- An incorrect or invalid PIN means the PIN was not accepted.
- A blocked PIN calls for the recovery guidance in [key approval recovery](key-approval-recovery.md).
- Other errors retain the generic signing failure message.

The approval list shows pending time remaining and up to three recently expired challenges. An expired ID reports its elapsed time. Use `safo approve --latest` to select the newest pending challenge when its creation time is unambiguous; confirmation and a reason remain required.
