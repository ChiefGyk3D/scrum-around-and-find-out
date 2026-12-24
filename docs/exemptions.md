# Guard exemptions

The dispatch guard has a few known false positives, and the guard itself is frozen except for bug fixes. An exemption is the narrow, owner-only way to say "this one finding is fine, for this brief, until this date" without editing guard code. It can only remove a finding. It never adds one, and it cannot touch a rule that stands in for an approval. The two paid-use rules can be exempted only for one exact brief, and every use needs its own key touch.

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

`add` and `remove` need a real terminal for input and output (they refuse with `--dry-run` or a pipe), and they refuse inside what looks like an agent session: when any environment variable starting with `CLAUDE` is set (a process that dropped `CLAUDECODE` and `CLAUDE_CODE_ENTRYPOINT` with `env -u` and reparented itself with `setsid` still carries the others, such as `CLAUDE_PID`), when a `claude` process is among their ancestors (read from `/proc`), or when the process tree cannot be read (so they refuse where there is no `/proc`; sign from a Linux machine, or file an issue for another platform's process lookup). This session check is a speed bump, not a barrier: a terminal can be allocated by anyone, and a determined process can hide its ancestry. The barrier is the hardware-key touch, with you reading the prompt before you touch. The guard also denies a Bash command that runs `safo exempt add` or `safo exempt remove`, found on the text with quotes, backslashes and spacing removed (diagnostic `exemption-write`), which is also only a speed bump. `add` prints the rule, scope, reason and expiry and **every entry the new manifest keeps** (in full, with its reason, marking used-up ones), so you sign exactly what is listed; it asks for `y`, and then asks your enrolled approval key to sign the new manifest. The touch prompt names what is signed, in this order: the rule and days, the scope kind, the scope value (cut at 60 characters with `...`), the reason, and the first 12 characters of the digest of the full payload. Read it before you touch. `add` rejects invisible, direction-control and line-separator characters (bidi marks, zero-width characters, U+0085, U+2028, U+2029) in the scope value and reason, so what you read is what is signed: only enrolled hardware keys (`sk-` types) with verified user presence can sign manifests or authorize a paid use. The software-key opt-in for `safo approve` does not apply. The signature is made in the model approval namespace over a payload that carries its own purpose field (`safo-exemption-manifest-v1`), so an approval record and an exemption can never stand in for each other.

Every `add` and `remove` writes a new manifest with a higher generation number. Entries that the old manifest did not list are not carried over. Before it writes, the command keeps a private dated copy of the old file in `~/.config/safo/exemptions.bak/` (a mode 0700 directory of mode 0600 files), prints a diff of what changes, writes atomically, reads the file back and verifies the new manifest, and records the new generation in the state file. `remove` takes the id from `list` and needs the same key touch. `list` reads only: it shows each entry as `valid` (a paid-use entry also says it asks for a key touch at each dispatch) or `ignored` with the reason, the manifest generation and the pinned one, and says plainly when the whole file or the state is unusable.

The signing key must already be enrolled (see [Key approval](key-approval.md)). A machine with no enrolled key cannot add exemptions.

## Removal revokes, and an older file is refused

A copy of a removed entry, whether pasted back into the file or restored from a backup, is not listed in the current manifest and is ignored. An older signed file put back whole carries an older generation. The guard records the highest generation it has honored in `~/.config/safo/exemptions.state` (JSON, mode 0600, opened with the same checks as the file) and treats a manifest older than that as a rolled-back file: no exemption applies, and the notice says so. The pin rises whenever the guard honors an entry, and `add` and `remove` set it. The state file holds nothing else: it no longer records which one-shot entries were used (see the paid-use rules below).

A state file that is damaged, not yours, or writable by others makes every exemption fail closed with a visible notice. So does a **missing** one, whenever the manifest generation is above 1, or a backup directory (`exemptions.bak/`) exists beside the file (an older signed file may be waiting in it): deleting the state file must not reset the pin. `safo exempt add` and `remove` create the state file when it is absent, except in those two cases, where they refuse (restore the state file, or start over by removing the exemptions file). They also refuse when the file's generation is older than the pinned one: signing a rolled-back file would bless its removed entries again, so the message says to restore the newest backup (from `exemptions.bak/`) or start over. The guard itself creates a missing state file only for a first-generation file with no backups beside it. This is why the install below denies agent writes to the state file: it is the one piece that no signature protects.

## What the guard does

When a dispatch is flagged, and only then, the guard reads the file. For each flagged rule it looks for an entry for that rule whose scope covers the brief, verifies the manifest signature against the enrolled roster, checks the state, and honors the entry. If every flagged rule is covered, the dispatch is allowed. If only some are, the covered ones are dropped and the rest still decide. The decision is logged with the rules that were exempted and the diagnostic `exempted`, and the session sees a one-line note naming the rule. If another notice also applies, the same row keeps its highest-priority notice code in `notice_diagnostic`, and the session sees both messages. The brief itself never reaches the log.

An exemption is never applied to a dispatch where the approval gate would deny, whatever the other rules say.

Nothing applies silently the other way either. These are logged (diagnostic `exemption-ignored`) and shown as a notice, and the finding stands:

- the file is unreadable, a link, not yours, writable by others, too large, not YAML, uses an alias or anchor, repeats a key, has an unknown key, lacks `expires`, has a bad or impossible date (such as `2026-13-45`), an over-long substring, more than 64 live (unexpired) entries, more than 256 rows in all, a repeated entry, or entries with no manifest: **no** exemption applies at all (fail closed);
- the manifest signature does not verify, its generation is older than the pinned one, or the state file is unusable: **no** exemption applies;
- one entry is expired (no notice: expired entries are not news, and the next `add` or `remove` drops them), dated more than 30 days ahead, created in the future, not listed in the manifest (any change to any field changes its identifier), names an unknown rule, names a rule that can never be exempted, or is a paid-use rule without a digest scope: that entry is ignored;
- a one-shot (paid-use) entry whose key touch at use is not given (no prompt can be shown, it is cancelled, it times out, or the signature does not verify): ignored, with a notice that says so.

## Rules that can never be exempted

An entry for one of these is ignored, and `add` refuses to make one. If a flagged dispatch holds any of them, no exemption is applied to it at all.

| Rule | Why |
|---|---|
| `approval-required` | A required approval is missing. |
| `approval-unavailable` | The approval check could not run. |
| `approval` | The maintainer's recorded OK for a gated model. |
| `unknown-model` | A model the guard cannot name might be a gated one. |
| `no-model` | A brief with no model may run on a gated one; this rule stands in for the approval gate. |
| `local-only` | Private, sensitive, or unclassified material stays local; an exemption never sends it to an external worker. |

Any rule added to the always-block set in the guard becomes unexemptable by that fact, except the two below: the list above is built from it.

## Paid-use rules: one exact brief, one dispatch

| Rule | Why it can be exempted at all |
|---|---|
| `gemini-paid` | A false positive on a brief that does not run a paid call. |
| `gemini-material` | A false positive on a brief that names no private material. |

These two can be exempted only with `match: digest`: one exact dispatch (prompt, model and subagent type, see the digest above). `add` refuses an issue or substring scope for them, and the guard ignores such an entry. The entry alone exempts nothing. **Each use needs a fresh key touch at the moment it is used, and the guard asks for it itself.** When a dispatch trips a paid-use rule and an entry matches that exact request, the guard shows the same key prompt a model approval uses (your terminal when the hook has one, otherwise the askpass dialog on your desktop) and asks your enrolled key to sign this one use. The signature is made in a namespace of its own (`safo-exemption-use-v1`), so a model approval, a manifest or an approval for the other paid service can never stand in for it, and a use signature is refused by all of their verifiers; it uses your enrolled model-approval keys. The dialog or terminal line starts with `EXEMPTION USE for one dispatch (not a model approval, not a manifest change)` and the dialog title is `SAFO exemption use`. A lock (`safo-key-prompt.lock` in your private `$XDG_RUNTIME_DIR`) keeps two guard hooks from stacking prompts by accident: a second dispatch that wants a touch while one prompt is open is denied with a notice. That lock is a nuisance guard, not a security barrier: a program running as you can remove the file, and a same-user location that such a program cannot remove does not exist (it cannot be made unremovable), so do not count on it to stop an agent from asking you twice. The guard only notices the cheap case, a lock file that is no longer the one it holds. With no private runtime directory it does not prompt at all. Other `safo` commands you run yourself do not take this lock. The signed text binds the rule, the scope value, the entry's identifier, the exact request digest, a fresh random nonce and the time. The guard checks that signature in the same process, against the enrolled keys, before it allows anything. The signature is never written anywhere, so there is no file to copy, restore or replay, and no used-entries list exists to clear: every dispatch asks again. The prompt shows the rule, the scope kind, the scope value (cut at 60 characters), the entry's short id and the first 12 characters of the request digest, in that order. If no prompt can be shown (no terminal and no display), the touch is cancelled, it times out, or the signature does not verify, the exemption does not apply and the dispatch is denied with a notice that says why. Two paid rules on one dispatch need two touches, and a dispatch that is denied anyway for another rule never asks.

The prompt is bounded inside the hook's budget. The guard hook has 20 seconds from the host (`GUARD_TIMEOUT_SECONDS`; the owner's decision of 2026-12-14, raised from 10): lookups stop at 17 seconds, the decision is due at 18 seconds, and a key touch may run until 17 seconds, which leaves a second to check the signature and write the decision (the decision is written by 18 seconds or not at all, so a touch must end before it). The key prompt gets at most 15 seconds, is not started with under 5 seconds left, and stops 0.5 seconds before that deadline. The scan of `~/.ssh` for your enrolled key handles is part of that window: it stops after 2 seconds, and it is refused (the exemption does not apply) if it finds more than 16 handles or 2048 entries, since an agent can write there. An agent can flood `~/.ssh` to trip either cap and deny key-touch exemptions. This affects availability only. It never bypasses the guard. The whole exemption check also runs in a worker the guard stops waiting for at the touch deadline plus a quarter second, so a stuck step still ends in a denial inside the budget. If the worker is still running, the guard delivers the denial and exits without writing a decision log or doing other follow-up work. **The installed hook timeout must match, and the guard must be told.** In `settings.json` (a guard file you apply) set `"timeout": 20` on the guard hook entry and add `"env": {"SAFO_GUARD_TIMEOUT": "20"}` at the top level. The guard reads `SAFO_GUARD_TIMEOUT` (a whole number from 1 to 60; anything else is not believed) and plans every deadline inside the smaller of that and its built-in 20 seconds; with no value it assumes the old 10. Under any value below 20 it never starts a key prompt it could be killed in: the exemption does not apply, and the notice names the setting to raise. `safo hooks status` prints a `guard timeout:` line that says `ok` or `MISMATCH` (hook timeout, `SAFO_GUARD_TIMEOUT` and what is expected). `safo hooks install` writes the 20 second timeout for a new entry; an existing entry and the `env` block are yours to change. The `env` key of `settings.json` is the Claude Code setting for environment variables; check it against the current Claude Code documentation when you apply it. Two paid rules on one dispatch share that window (each touch needs at least 5 seconds left). If you miss the touch, dispatch again.

On timeout, the guard stops the private process group for a dialog. It uses Linux process file descriptors (pidfds) to signal individual helpers and the terminal signer safely, even if a process ID gets reused. It skips any process it cannot open. Without pidfd support, only the private dialog group is stopped. The terminal signer shares the foreground group, so it and helpers outside the dialog group can remain running. The guard never falls back to signaling individual processes by numeric ID.

## The guard refuses writes to the files

The guard refuses `Edit`, `Write`, `MultiEdit` and `NotebookEdit` calls that resolve to the exemptions file, its state file or anything under its backup directory (a symlink to any of them counts). For Bash, a command naming `exemptions.yaml`, `exemptions.state`, `exemptions.bak`, their lock files or the configured protected names and paths must be one plain read of one literal path (`cat`, `head`, `tail`, `stat`, `wc` or `ls`, no glob, variable, redirect or second command). The guard checks names with quotes, backslashes, whitespace and concatenation characters removed.

For Bash, the guard removes quotes and backslashes and collapses repeated slashes and `/./` before checking config names. Each mention of `.config/safo` or the resolved config directory must name one file directly inside it to qualify for the pipeline allowance. The filename must match `[A-Za-z0-9_][A-Za-z0-9._-]*` and cannot start with `exemptions`. The token cannot contain a glob, a variable, `..` or `~user`.

The allowance covers one pipeline, including a single command. Each segment can start with `timeout N` or `timeout -k N N` using decimal integers. The command must be `safo`, `safo-cards`, `cat`, `head`, `tail`, `grep`, `wc`, `ls`, `stat`, `diff`, `sha256sum` or `jq`. A pager with a shell escape (`less`) and an in-place editor (`yq -i`) are not on the list. Pipes and globs inside quotes are not shell syntax and do not count. The allowance excludes `safo exempt`, semicolons, newlines, `&&`, `||`, background commands, dollar signs, backticks and glob characters (`* ? [ ] { }`). Only descriptor redirects such as `2>&1` and output to `/dev/null` qualify. For example, `timeout 60 safo audit --board ~/.config/safo/board.yaml 2>&1 | tail -1` qualifies. All other commands naming the directory must pass the single plain read rule.

Independently, the guard expands a leading `~/`, `$HOME/` or `${HOME}/` and normalizes paths without following symlinks. For destructive commands it refuses the config directory, anything beneath it, protected files and config ancestors through `~/.config`. It also refuses normalized relative paths containing a `.config` component, including `cd ~ && rm -rf .config`, and a `..` that climbs above the config directory, such as `rm -rf ~/.config/..`. Destructive commands include write verbs, interpreters, output redirects, `-delete`, `tar`, `unzip`, `git` and `find`. Globs matching protected files or the backup directory are refused even for reads. Destructive commands match globs and unquoted brace expressions component-wise against protected paths and their ancestors (so `rm -rf /*`, `rm -rf /home/{owner,other}`, `rm -rf ~/.*`, `rm -rf /**/.config/safo`, unquoted `rm -rf **`, `cd` or `pushd` into an ancestor with relative globs, and `dotglob` or `GLOBIGNORE` with destructive globs stay refused, while `ls ~/.*`, `rm -rf /tmp/{a,b}`, and bare `*` or `*.yaml` inside inline code do not cross `/`). A single unchained `cat` writing a quoted here-document (`<< 'EOF'`, `<< "EOF"`, `<< \EOF` or `<<-`) to one literal output path is checked on its outer command and destination path rather than its literal body.

Every other mention of the directory counts as a directory reference, including a bare directory, a trailing slash, `safo-link` and nested paths. Any directory reference or mention of `XDG_CONFIG_HOME` or `SAFO_EXEMPTIONS` requires one plain read of one literal path. A config path with a `..` component does not qualify. The guard also checks for globs and variables under `.config` and for `cd` or `pushd` into it.

The bare word `exemptions` does not block repository work such as `cp docs/exemptions.md /tmp`. When a command contains `exempt` and names a config path, a protected name or a path containing both `exempt` and a glob or variable, the guard refuses write verbs and redirects to exemption names, config paths or globs. It refuses inline interpreter code alongside `exempt` anywhere in the command (even `python3 -c 'print("exempt")'`), and refuses `safo` (or `python -m safo*`, wrappers, dynamic command words and indirect executors) with `exempt add` or `exempt remove` even with intervening options or quoted separators, without blocking unrelated commands whose paths happen to contain those substrings (such as `cd .../safo-1209-ro-exempt && git add ...`).

This is a speed bump. The barrier for entries is the owner's reading of the key prompt and touching the key, and the manifest signature makes a hand-made entry worthless. An event too large for the guard to parse is checked by the same text match on the bytes it did read, and denied when it is a Bash call naming the files; and because the rest of it cannot be read, any oversized Bash event is denied outright while an exemptions file or its state file exists (the message says the command was too large to check).

The guard hook is installed for `Agent`, `Task` and `Bash` only, and the matcher is not widened for this. The Edit and Write refusal is therefore the owner's Claude Code permission rule, applied when the exemptions are put live. Add these deny entries to the user settings (the `deny` list under `permissions`):

```
Edit(~/.config/safo/exemptions.yaml)
Edit(~/.config/safo/exemptions.state)
Edit(~/.config/safo/exemptions.bak/**)
```

One `Edit` rule is enough: the Claude Code permissions documentation (https://code.claude.com/docs/en/permissions, read 2026-12-14) says an `Edit(path)` rule covers `Write` and `NotebookEdit` and the legacy `MultiEdit`, and that path rules written for `Write`, `MultiEdit` or `NotebookEdit` are accepted but never match. The guard itself still refuses all four tools.
If the exemptions file is somewhere else (`$SAFO_EXEMPTIONS`), deny that path, its `.state` sibling and its `.bak/` directory instead.

## Threats this is built against

- An agent adds its own exemption: a hand-written entry is not in the signed manifest, and signing needs the owner's key touch; the session refusal in `safo exempt add` and `remove` and the guard's denial of a Bash command running them are speed bumps on top, and the guard and the permission rules refuse writes to the files.
- An agent edits a signed entry (widening the scope, extending the expiry, changing the rule): every field is in the identifier the manifest lists, so the edited entry is not listed.
- Replay of a removed entry, a backup or an older signed file: the entry is not in the current manifest, or the file's generation is older than the pinned one. A revoked or removed key stops verifying at once.
- Reuse of a one-shot entry: every use needs its own fresh key touch inside the guard, signed over the exact request and a fresh nonce and checked at once, and never stored, so nothing can be copied, restored or replayed. The state file holds only the generation pin.
- A hostile or damaged file (a symlink or FIFO in its place, a huge file, deep nesting, aliases, duplicate keys that hide an entry): bounded, regular-file-only, duplicate-key-safe loading, and any failure exempts nothing.
- A broad pattern slipping through: no patterns exist; substrings are literal and at most 200 characters.
- A real gate weakened: the approval rules are not exemptable, nothing is exempted where the approval gate would deny, the paid-use rules need an exact digest and a key touch for every use, and an absent file changes nothing.
- A silent failure: every failure to load, parse or verify is shown and logged with a fixed diagnostic that quotes nothing from the file.

Residual risk of the Bash refusal: it is a text match (and for an oversized event it sees only the first megabyte), so a spelling it cannot see gets through (a path assembled from pieces at run time, a `cd` through a variable, a script that builds the name). The layers that do not depend on it are the manifest signature, the generation pin and the owner's permission deny rules above. Do not rely on the text match alone.

Known limits: an exemption on a substring covers every future brief containing that text until it expires, so choose the narrowest scope that works (an issue or a digest when you can) and the shortest expiry. The state file holds only the pinned generation and is protected by the write refusals and the permission rules, not by a signature: someone who can write it can lower the pin, and then restore an older signed file, which brings back entries that were removed in between. That is still reachable and is a residual risk. What it buys is limited to time-limited entries (substring, issue or digest scopes of the other rules) that an older manifest listed and that have not yet expired, at most 30 days; it cannot revive a paid-use exemption, which needs a fresh key touch whatever the files say, and it cannot add an entry that was never signed. A signed anchor would need the guard to hold a key or the owner to touch at every dispatch, which is more mechanism than this risk warrants; keep the deny entries above in place and remove an entry you no longer want, then check `safo exempt list`.
