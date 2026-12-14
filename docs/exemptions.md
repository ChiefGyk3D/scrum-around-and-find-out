# Guard exemptions

The dispatch guard has a few known false positives, and the guard itself is frozen except for bug fixes. An exemption is the narrow, owner-only way to say "this one finding is fine, for this brief, until this date" without editing guard code. It can only remove a finding. It never adds one, and it cannot touch a rule that guards money, private material or an approval.

## What an entry is

One file, `~/.config/safo/exemptions.yaml` (`$XDG_CONFIG_HOME/safo/exemptions.yaml` when that is set; `$SAFO_EXEMPTIONS` names any other absolute path). The file is yours alone: owned by you, not writable by group or others, a regular file (not a link), at most 256 KiB and 64 entries.

```yaml
version: 1
exemptions:
- rule: no-issue
  match: substring
  value: web-fetch helper
  reason: the fetch helper reads public pages only
  expires: '2026-12-20'
  created: '2026-12-13'
  created_by: owner
  signature: '-----BEGIN SSH SIGNATURE-----...'
```

| Key | Meaning |
|---|---|
| `rule` | One guard rule id from the guard log (for example `no-issue`, `no-local-step`, `lead-waits`). |
| `match` and `value` | The scope. `digest`: the SHA-256 of the exact brief text (64 lowercase hex). `issue`: `OWNER/REPO#N`, matched against the brief's `issue:` line. `substring`: a literal piece of the brief, at most 200 characters. Never a pattern: `.*` is three literal characters, and case counts. |
| `reason` | Why, at most 300 characters. Shown by `safo exempt list`. |
| `expires` | Required. An ISO date at most 30 days ahead (and at most 30 days after `created`). It is valid through that day, UTC. |
| `created`, `created_by` | When and by whom. |
| `signature` | An OpenSSH signature by an enrolled approval key over every field above (see below). |

## Adding, listing and removing

```
safo exempt add --rule no-issue --contains 'web-fetch helper' --reason 'public pages only' --days 14
safo exempt add --rule no-local-step --issue ChiefGyk3D/example#12 --reason 'one-off' --days 3
safo exempt add --rule no-issue --brief-file brief.txt --reason 'this exact brief' --days 1
safo exempt list
safo exempt remove ID
```

`add` and `remove` need a real terminal for input and output (they refuse with `--dry-run`, with a pipe, or from an agent session). `add` prints the rule, scope, reason and expiry, asks for `y`, and then asks your enrolled approval key to sign: the same key and touch that `safo approve` uses, any enrolled key works, and the signature is made in the model approval namespace over a payload that carries its own purpose field (`safo-exemption-v1`), so an approval record and an exemption can never stand in for each other. Before it writes, `add` keeps a private dated backup of the old file (`exemptions.yaml.bak-<UTC stamp>`, mode 0600), prints a diff of what changes, writes atomically, reads the file back and verifies the new entry. `remove` takes the id from `list` and needs the same key touch. `list` reads only: it shows each entry as `valid` or as `ignored` with the reason, and says plainly when the whole file is unusable.

The signing key must already be enrolled (see [Key approval](key-approval.md)). A machine with no enrolled key cannot add exemptions.

## What the guard does

When a dispatch is flagged, and only then, the guard reads the file. For each flagged rule it looks for an entry for that rule whose scope covers the brief, and verifies that entry's signature against the enrolled roster. If every flagged rule is covered, the dispatch is allowed. If only some are, the covered ones are dropped and the rest still decide. The decision is logged with the rules that were exempted and the diagnostic `exempted`, and the session sees a one-line note naming the rule. The brief itself never reaches the log.

Nothing applies silently the other way either. These are logged (diagnostic `exemption-ignored`) and shown as a notice, and the finding stands:

- the file is unreadable, a link, not yours, writable by others, too large, not YAML, uses an alias or anchor, repeats a key, has an unknown key, lacks `expires`, has a bad date, an over-long substring, more than 64 entries or a repeated entry: **no** exemption applies at all (fail closed);
- one entry is expired, dated more than 30 days ahead, created in the future, unsigned, signed by a key that is not enrolled or is revoked, or its signature does not match its fields (any change to any field, including the expiry, voids it), names an unknown rule, or names a rule that can never be exempted: that entry is ignored.

## Rules that can never be exempted

An entry for one of these is ignored, and `add` refuses to make one. If a flagged dispatch holds any of them, no exemption is applied to it at all.

| Rule | Why |
|---|---|
| `gemini-paid` | Paid use of the vendor API. |
| `gemini-material` | Private material for the free tier. |
| `approval-required` | A required approval is missing. |
| `approval-unavailable` | The approval check could not run. |
| `approval` | The maintainer's recorded OK for a gated model. |
| `unknown-model` | A model the guard cannot name might be a gated one. |

Any rule added to the always-block set in the guard becomes unexemptable by that fact: the list above is built from it.

## Agents cannot write the file

The guard refuses `Edit`, `Write`, `MultiEdit` and `NotebookEdit` calls that resolve to the exemptions file (a symlink to it counts), and any Bash command that names it (quotes and backslashes inside the name do not hide it) other than one plain read such as `cat` or `head`. This is a speed bump for an honest agent. The security boundary is the signature: an entry counts only if an enrolled key signed it, and an agent has no terminal and no key.

For the Edit and Write refusal to run, the guard must be invoked for those tools. The installed hook matcher today is `Agent|Task|Bash`; until the owner extends it (and re-runs `safo hooks install`), only the Bash part is live. The platform's own permission rules are a second layer the owner can add in the Claude Code settings: deny `Edit` and `Write` on the file's path.

## Threats this is built against

- An agent adds its own exemption: it cannot sign (no terminal, no key touch), cannot write the file (guard refusal), and a hand-written entry fails verification and is logged.
- An agent edits a signed entry (widening the scope, extending the expiry, changing the rule): every field is in the signed payload, so the signature no longer verifies.
- Replay of an old or copied entry: it carries its own expiry, never more than 30 days, and the guard checks the date on every use. A revoked or removed key stops verifying at once.
- A hostile or damaged file (a symlink or FIFO in its place, a huge file, deep nesting, aliases, duplicate keys that hide an entry): bounded, regular-file-only, duplicate-key-safe loading, and any failure exempts nothing.
- A broad pattern slipping through: no patterns exist; substrings are literal and at most 200 characters.
- A real gate weakened by default: the paid-use and approval rules are not exemptable, an exemption only removes a finding it names, and an absent file changes nothing.
- A silent failure: every failure to load, parse or verify is shown and logged with a fixed diagnostic that quotes nothing from the file.

Known limit: an exemption on a substring covers every future brief containing that text until it expires, so choose the narrowest scope that works (an issue or a digest when you can) and the shortest expiry.
