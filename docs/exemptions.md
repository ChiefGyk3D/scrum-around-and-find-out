# Guard exemptions

The dispatch guard has a few known false positives, and the guard itself is frozen except for bug fixes. An exemption is the narrow, owner-only way to say "this one finding is fine, for this brief, until this date" without editing guard code. It can only remove a finding. It never adds one, and it cannot touch a rule that stands in for an approval. The two paid-use rules can be exempted only for one exact brief and one dispatch.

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
  nonce: 0123456789abcdef0123456789abcdef
manifest:
  generation: 3
  idents:
  - 4b0c...   # the full SHA-256 of each live entry, 64 hex characters
  signature: '-----BEGIN SSH SIGNATURE-----...'
```

| Key | Meaning |
|---|---|
| `rule` | One guard rule id from the guard log (for example `no-issue`, `no-local-step`, `lead-waits`). |
| `match` and `value` | The scope. `digest`: the SHA-256 (64 lowercase hex) of one exact dispatch: its prompt, its `model` field and its `subagent_type` field, so the same text sent to another model or agent type is another brief. `safo exempt digest --brief-file brief.txt --model sonnet --subagent-type general-purpose` prints it (leave out a field the dispatch does not carry). `issue`: `OWNER/REPO#N`, matched against the brief's `issue:` line. `substring`: a literal piece of the brief, at most 200 characters. Never a pattern: `.*` is three literal characters, and case counts. |
| `reason` | Why, at most 300 characters. Shown by `safo exempt list`. |
| `expires` | Required. An ISO date at most 30 days ahead (and at most 30 days after `created`). It is valid through that day, UTC. |
| `created`, `created_by`, `nonce` | When, by whom, and a random value that makes every entry's identifier unique. |
| `manifest` | A generation number, the identifiers of every live entry, and an OpenSSH signature by an enrolled approval key over both. |

An entry counts only when its identifier (a SHA-256 over every field above) is listed in a manifest whose signature verifies. The entries carry no signature of their own: the one signature on the manifest covers all of them, so adding or removing an entry is one key touch.

## Adding, listing and removing

```
safo exempt add --rule no-issue --contains 'web-fetch helper' --reason 'public pages only' --days 14
safo exempt add --rule no-local-step --issue ChiefGyk3D/example#12 --reason 'one-off' --days 3
safo exempt add --rule gemini-paid --brief-file brief.txt --model sonnet --subagent-type general-purpose --reason 'this exact brief' --days 1
safo exempt digest --brief-file brief.txt --model sonnet --subagent-type general-purpose
safo exempt list
safo exempt remove ID
```

`add` and `remove` need a real terminal for input and output (they refuse with `--dry-run` or a pipe), and they refuse inside an agent session: when `CLAUDECODE` or `CLAUDE_CODE_ENTRYPOINT` is set, when a `claude` process is among their ancestors (read from `/proc`), or when the process tree cannot be read (so they refuse where there is no `/proc`; sign from a Linux machine, or file an issue for another platform's process lookup). A terminal alone proves nothing, because an agent can allocate one; the key touch is what proves a person is there. The guard also denies an agent Bash command that runs `safo exempt add` or `safo exempt remove` (diagnostic `exemption-write`). `add` prints the rule, scope, reason and expiry and **every entry the new manifest keeps** (in full, with its reason, marking used-up ones), so you sign exactly what is listed; it asks for `y`, and then asks your enrolled approval key to sign the new manifest. The touch prompt names what is signed (the rule, scope kind and value, days, reason, and the first 12 characters of the manifest digest): the same key and touch that `safo approve` uses, and any enrolled key works. The signature is made in the model approval namespace over a payload that carries its own purpose field (`safo-exemption-manifest-v1`), so an approval record and an exemption can never stand in for each other.

Every `add` and `remove` writes a new manifest with a higher generation number. Entries that the old manifest did not list are not carried over. Before it writes, the command keeps a private dated copy of the old file in `~/.config/safo/exemptions.bak/` (a mode 0700 directory of mode 0600 files), prints a diff of what changes, writes atomically, reads the file back and verifies the new manifest, and records the new generation in the state file. `remove` takes the id from `list` and needs the same key touch. `list` reads only: it shows each entry as `valid`, `used up (one-shot)` or `ignored` with the reason, the manifest generation and the pinned one, and says plainly when the whole file or the state is unusable.

The signing key must already be enrolled (see [Key approval](key-approval.md)). A machine with no enrolled key cannot add exemptions.

## Removal revokes, and an older file is refused

A copy of a removed entry, whether pasted back into the file or restored from a backup, is not listed in the current manifest and is ignored. An older signed file put back whole carries an older generation. The guard records the highest generation it has honored in `~/.config/safo/exemptions.state` (JSON, mode 0600, opened with the same checks as the file) and treats a manifest older than that as a rolled-back file: no exemption applies, and the notice says so. The pin rises whenever the guard honors an entry, and `add` and `remove` set it. The state file also lists the one-shot entries already used.

A state file that is damaged, not yours, or writable by others makes every exemption fail closed with a visible notice. So does a **missing** one, whenever the manifest generation is above 1, any one-shot (paid-use) entry is listed, or a backup directory (`exemptions.bak/`) exists beside the file (an older signed file may be waiting in it): deleting the state file must not reset the pin or bring a used entry back. `safo exempt add` and `remove` create the state file when it is absent, except in those three cases, where they refuse (nobody can say which one-shot entries were used; restore the state file, or start over by removing the exemptions file). They also refuse when the file's generation is older than the pinned one: signing a rolled-back file would bless its removed and used-up entries again, so the message says to restore the newest backup (from `exemptions.bak/`) or start over. The guard itself creates a missing state file only for a first-generation file with no one-shot entry. This is why the install below denies agent writes to the state file: it is the one piece that no signature protects.

## What the guard does

When a dispatch is flagged, and only then, the guard reads the file. For each flagged rule it looks for an entry for that rule whose scope covers the brief, verifies the manifest signature against the enrolled roster, checks the state, and honors the entry. If every flagged rule is covered, the dispatch is allowed. If only some are, the covered ones are dropped and the rest still decide. The decision is logged with the rules that were exempted and the diagnostic `exempted`, and the session sees a one-line note naming the rule. The brief itself never reaches the log.

An exemption is never applied to a dispatch where the approval gate would deny, whatever the other rules say.

Nothing applies silently the other way either. These are logged (diagnostic `exemption-ignored`) and shown as a notice, and the finding stands:

- the file is unreadable, a link, not yours, writable by others, too large, not YAML, uses an alias or anchor, repeats a key, has an unknown key, lacks `expires`, has a bad or impossible date (such as `2026-13-45`), an over-long substring, more than 64 live (unexpired) entries, more than 256 rows in all, a repeated entry, or entries with no manifest: **no** exemption applies at all (fail closed);
- the manifest signature does not verify, its generation is older than the pinned one, or the state file is unusable: **no** exemption applies;
- one entry is expired (no notice: expired entries are not news, and the next `add` or `remove` drops them), dated more than 30 days ahead, created in the future, not listed in the manifest (any change to any field changes its identifier), names an unknown rule, names a rule that can never be exempted, or is a paid-use rule without a digest scope: that entry is ignored;
- a one-shot entry that was already used: ignored.

## Rules that can never be exempted

An entry for one of these is ignored, and `add` refuses to make one. If a flagged dispatch holds any of them, no exemption is applied to it at all.

| Rule | Why |
|---|---|
| `approval-required` | A required approval is missing. |
| `approval-unavailable` | The approval check could not run. |
| `approval` | The maintainer's recorded OK for a gated model. |
| `unknown-model` | A model the guard cannot name might be a gated one. |
| `no-model` | A brief with no model may run on a gated one; this rule stands in for the approval gate. |

Any rule added to the always-block set in the guard becomes unexemptable by that fact, except the two below: the list above is built from it.

## Paid-use rules: one exact brief, one dispatch

| Rule | Why it can be exempted at all |
|---|---|
| `gemini-paid` | A false positive on a brief that does not run a paid call. |
| `gemini-material` | A false positive on a brief that names no private material. |

These two can be exempted only with `match: digest`: one exact dispatch (prompt, model and subagent type, see the digest above). `add` refuses an issue or substring scope for them, and the guard ignores such an entry. Each such entry is one-shot: the first dispatch it exempts uses it up (recorded in the state file under a lock, before the dispatch is allowed; if it cannot be recorded, nothing is exempted), and a second dispatch of the same brief is flagged again. A one-shot entry is not used up by a dispatch that is still denied for another rule. To exempt the same brief again, remove the entry and add a new one.

## Agents cannot write the files

The guard refuses `Edit`, `Write`, `MultiEdit` and `NotebookEdit` calls that resolve to the exemptions file, its state file or anything under its backup directory (a symlink to any of them counts). It refuses any Bash command that names one of the protected file names (`exemptions.yaml`, `exemptions.state`, `exemptions.bak`, and their lock files; the bare word `exemptions` alone is not enough, so `pytest tests/test_exemptions_1084.py`, `git add src/safo/exemptions.py` or `git log -- docs/exemptions.md` are not touched). A command that says `exempt` in any spelling and also has a write verb (`rm`, `mv`, `cp`, `ln`, `tee`, `truncate`, `touch`, `dd`, `install`, `shred`, `unlink`, `chmod`, `chown`, `sed -i`, `perl -i`, an interpreter `-c` or `-e`) or a redirect into a path that says `exempt`, names `.config` or holds a glob, is refused too, so a glob that expands to the files is caught without spelling them (this also refuses `cp` or `git rm` of the repository's own `exemptions.py`: use the editor tools for repository files), that runs `safo exempt add` or `safo exempt remove`, or that names the config directory in a spelling it can detect (`.config/safo`, `$XDG_CONFIG_HOME`, `SAFO_EXEMPTIONS`, a glob or variable segment in a path under `.config`, or a `cd` or `pushd` into `.config`), with quotes and backslashes inside a name not hiding it. The one exception is a single plain read of one literal path (`cat`, `head`, `tail`, `less`, `stat`, `wc` or `ls`, no glob, variable, redirect or second command). This is a speed bump for an honest agent. The security boundary for entries is the manifest signature: an agent cannot sign, because the key touch is the owner's. An event too large for the guard to parse is checked by the same text match on the bytes it did read, and denied when it is a Bash call naming the files.

The guard hook is installed for `Agent`, `Task` and `Bash` only, and the matcher is not widened for this. The Edit and Write refusal is therefore the owner's Claude Code permission rule, applied when the exemptions are put live. Add these deny entries to the user settings (`permissions.deny`):

```
Edit(~/.config/safo/exemptions.yaml)
Write(~/.config/safo/exemptions.yaml)
MultiEdit(~/.config/safo/exemptions.yaml)
NotebookEdit(~/.config/safo/exemptions.yaml)
Edit(~/.config/safo/exemptions.state)
Write(~/.config/safo/exemptions.state)
MultiEdit(~/.config/safo/exemptions.state)
NotebookEdit(~/.config/safo/exemptions.state)
Edit(~/.config/safo/exemptions.bak/**)
Write(~/.config/safo/exemptions.bak/**)
MultiEdit(~/.config/safo/exemptions.bak/**)
NotebookEdit(~/.config/safo/exemptions.bak/**)
```

If the exemptions file is somewhere else (`$SAFO_EXEMPTIONS`), deny that path, its `.state` sibling and its `.bak/` directory instead.

## Threats this is built against

- An agent adds its own exemption: it cannot sign (the key touch is the owner's; `safo exempt add` and `remove` also refuse an agent session, and the guard denies an agent running them), cannot write the files (guard and permission refusals), and a hand-written entry is not in the signed manifest.
- An agent edits a signed entry (widening the scope, extending the expiry, changing the rule): every field is in the identifier the manifest lists, so the edited entry is not listed.
- Replay of a removed entry, a backup or an older signed file: the entry is not in the current manifest, or the file's generation is older than the pinned one. A revoked or removed key stops verifying at once.
- Reuse of a one-shot entry: its use is recorded under a lock in the state file before the dispatch is allowed.
- A hostile or damaged file (a symlink or FIFO in its place, a huge file, deep nesting, aliases, duplicate keys that hide an entry): bounded, regular-file-only, duplicate-key-safe loading, and any failure exempts nothing.
- A broad pattern slipping through: no patterns exist; substrings are literal and at most 200 characters.
- A real gate weakened: the approval rules are not exemptable, nothing is exempted where the approval gate would deny, the paid-use rules need an exact digest and are used up once, and an absent file changes nothing.
- A silent failure: every failure to load, parse or verify is shown and logged with a fixed diagnostic that quotes nothing from the file.

Residual risk of the Bash refusal: it is a text match (and for an oversized event it sees only the first megabyte), so a spelling it cannot see gets through (a path assembled from pieces at run time, a `cd` through a variable, a script that builds the name). The layers that do not depend on it are the manifest signature, the generation pin and the owner's permission deny rules above. Do not rely on the text match alone.

Known limits: an exemption on a substring covers every future brief containing that text until it expires, so choose the narrowest scope that works (an issue or a digest when you can) and the shortest expiry. The state file is protected by the write refusals and the permission rules, not by a signature: someone who can write it can lower the pin or clear the used list, so keep the deny entries above in place. Deleting the state file and restoring an older first-generation signed file together defeats the rollback pin for the same reason (a first-generation file with no one-shot entry looks the same as a fresh install), which again needs a write to the files that the refusals and deny rules stop.
