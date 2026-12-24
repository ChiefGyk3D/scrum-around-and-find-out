# Usage, routing and outcomes


The phrase `use the weaker token method` and the terminal requirement are accident rails: a program running as you can supply them through a pseudo-terminal. Until the root policy floor is applied, a program running as you can switch the method by editing the method line in a file the owner account can write. The root-owned policy floor is the barrier against weakening dispatch approval; key changes rely on the sudo password. Set it with `safo approve policy --floor key`.

## Guided setup

Run `safo approve setup` in a real terminal to inspect readiness and configure approval. Choose key (or press Enter) to select hardware-key approval; choose token to use the weaker typed-word method. The wizard checks for a usable roster key with a matching local public key and a usable private handle file before recording the key method; an explicitly configured public path can be used with an agent. If none is present, it offers enrollment into the existing roster or bootstraps a new roster. When offered a spare, answer yes to enroll it now or no to finish. Enroll two keys on two different physical devices and store the spare apart. A safe re-run shows readiness and offers only missing steps; existing keys, roster and configuration are preserved. If input or output is not a terminal, setup changes nothing and prints these commands with explanations for a real terminal:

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

Select a different method later with `safo approve method`. Its report retains the spare key warning when the enrolled key count is unknown. A downgrade from key to token requires the downgrade guard's explicit acceptance and terminal confirmation, and a key policy floor cannot be overridden.

Rehearsal checklist:

- Use an isolated HOME: put copies of the agents files in their default configuration location under a temporary home directory. Unset `SAFO_AGENTS` and `SAFO_AGENTS_LOCAL`.
- For root operations, use a throwaway Linux user or container with its own trust directory (unverified).
- Run setup in that environment; setup follows the guard's own configuration. Inspect readiness, re-run setup and check that completed steps are skipped.
- To edit an explicit target instead, run `safo approve method key --file /path/to/agents.yaml` with an absolute path to an existing copy. The method command refuses writes while `SAFO_AGENTS` or `SAFO_AGENTS_LOCAL` is set.


These commands turn "which agent should do this?" from a feeling into a measurement, and `safo hooks` makes Claude Code
hold the lead to the answer. None of them dispatches anything: the lead reads the answer and decides.

```sh
safo usage                          # what each agent has used and has left
safo route research                 # which agent should take a task of this shape, and why
safo outcome add --agent codex --shape research --review-rounds 1 --note "..."
safo usage --report                 # the month, from the outcomes log
safo local run --shape ci-log-summary --prompt-file log-summary.txt
safo local report                   # how often briefs and sessions really used the local model
safo hooks install                  # make Claude Code enforce the routing rules (warn mode first)
safo hooks status                   # the guard mode and what it has logged
```

## Approve a gated model

In key mode, a denied dispatch names a challenge ID. After [setting up a hardware key](key-approval-apply.md), use a terminal:

```sh
safo approve --list
safo approve CHALLENGE_ID
safo approve --latest
safo approve setup  # choose a method and enroll keys interactively
safo approve doctor
safo approve method [key|token] [--check] [--accept-weaker] [--allow-unlocked-replace]  # report, preview or select the approval method
safo approve keys list
safo approve keys add --bootstrap --label first  # initial enrollment when the trust directory is absent or empty
safo approve keys add --label replacement
safo approve keys add --check replacement
safo approve keys revoke LABEL
safo approve keys revoke --check LABEL
safo approve keys remove LABEL
safo approve keys remove --check LABEL
```

The list shows pending time remaining and up to three recently expired challenges. `--latest` selects the newest pending challenge when its creation time is unambiguous; review the displayed brief and confirm with a reason. Expired challenges cannot be approved.

For an existing method file, the command fails closed if atomic exchange is unavailable. Use `safo approve method key --allow-unlocked-replace` to explicitly permit replacement; it warns that a concurrent edit could be lost.

Review the displayed script and type yes to revoke an active key; the script backs up the revocation list and restores it if read-back fails. The check confirms the key is revoked. To remove a revoked key, review the displayed script and type yes; it backs up the roster and restores it if read-back fails. The removal check confirms the label is absent. The last active key cannot be revoked or removed in key mode unless `--i-understand-lockout` is supplied and `lock out all keys` is entered with terminal input and output. Enroll at least two keys and keep the spare elsewhere. For a lost key, revoke it, remove it, add a replacement, then list the keys to read them back. Run each change in a real terminal. See [key management](wiki-key-management.md) for rollback and recovery.

The pending list shows the ID, model, digest prefix and the time remaining. The read-only key list has columns `LABEL FINGERPRINT STATE ENROLLED`, in that order. The last column shows a valid enrollment date only when the comment exactly matches `enrolled YYYY-MM-DD`; otherwise it shows `unknown`. The word `keys` is reserved for key commands; challenge IDs are hexadecimal. The confirmation shows the excerpt and issue; compare the digest
prefix with the denial, confirm, type a reason at the prompt, then enter the PIN and touch the key. The approval lasts
up to 15 minutes and permits one matching dispatch of the exact brief. Token mode uses the existing token instead.

After the touch prompt, `invalid format` has several possible causes: OpenSSH uses it as a catch-all for security-key errors. A verified common cause is that the attached YubiKey does not hold the key file; the log shows `FIDO_ERR_NO_CREDENTIALS`, and `safo approve` identifies that pattern. See [signing failures](key-approval.md#signing-failures) for troubleshooting.

## What stays on your machine

`safo usage` reads files and runs commands on this machine, read-only, and sends nothing about your sessions anywhere.
Its only network requests are the two it cannot avoid, both made with your own logins:

- `gh agent-task list` (and, only with `--billing`, one billing read) asks GitHub for your Copilot tasks. `safo` never asks for
  a broader token scope on your behalf; if the token cannot read the billing endpoint the answer is `unknown`.
- A read-only probe of each Ollama endpoint you configured: `GET /api/tags` and `GET /api/ps` with a 3-second timeout. It never
  calls `/api/generate`, so a probe can never load a model.

## Where the numbers come from

| Agent | Source | Gives |
|---|---|---|
| Codex | `~/.codex/sessions/**/*.jsonl`, the `token_count` rows | `plan_type`, the weekly window identified by `window_minutes` in the newest session, its percent used and reset time, and per-session token totals. The reading is unknown with a reason if it is over 30 minutes old or cannot be read |
| Claude Code | `~/.claude/projects/**/*.jsonl`, subagent transcripts included | Messages and tokens per model family (Opus, Sonnet, Haiku, and "other" for any other model), de-duplicated by message id; only the four token counters are read, so new fields in the usage object are ignored |
| Copilot | `gh agent-task list`; optionally the billing endpoint | Sessions this month; exact premium requests only if the token may read billing |
| Ollama | `GET /api/tags`, `GET /api/ps` | Reachable or not, installed models, loaded models |

A half-written last line (an agent is still writing) is skipped. A Codex window whose reset time has passed is reported as
unknown rather than as stale usage. `--json` prints the same data for a script; the exit code is always 0.

## Local-model use report

`safo local report [--days N] [--json]` counts, by code and from local files only, how often the local model is really
used (#372, baseline #380). No model is called and nothing is written or created: every file is only read. It prints,
per day, per week and per model (the last 28 days unless `--days`, 1 to 3660): dispatches, dispatches with the local LLM
reachable, briefs that name llm-local (the guard's `local_step`, a substring match on the brief text, so it shows that a
brief mentions llm-local and not that a step ran), briefs with a `local-llm` line, and briefs with neither. The sources
are the dispatch-guard log (`~/.local/state/agent-dispatch-guard/log.jsonl`), the `safo hooks status` counts (the same
summary function, read without taking the log's lock), and the `llm-local` calls log and `state.json` (calls by task
and model, admit and busy counts). The dispatch-guard and `llm-local` files are looked for under the home directory
only, the way their writers place them, and ignore `XDG_STATE_HOME` and `XDG_DATA_HOME`; the hooks log keeps following
`XDG_STATE_HOME`, as the guard that writes it does.

Safety: each file is opened without following a symlink or waiting on a FIFO, only the last 8 MiB and 100,000 lines are
read, and a line that is malformed, torn (no trailing newline), over 4 KiB or has a timestamp that is not exactly
`YYYY-MM-DDTHH:MM:SS` is counted, not fatal. The logs carry local time without a zone, so "today" and the window use the
local date of the clock; a row dated after today is counted as malformed and as future. If both `~/.local/state/llm-local`
and `~/.local/share/llm-local` hold a `calls.jsonl`, only the first is read. The `llm-local` calls log carries typed rows: `kind=call` rows count as calls when `status` is `ok` (rows with no
`kind`, written by the old tool, count as ok calls too), `failed` and `busy` rows are listed on their own lines by reason,
and `kind=outcome` rows (accepted, rewritten, discarded, fact-error) are joined to their call by id. The latest outcome of a
call counts; an outcome with no call is counted as an orphan; the accept rate by task and by model is computed in code. A
row of an unknown kind, status or outcome is counted as malformed. When the dispatch-guard rows carry `na_reason_class`, its
counts per day and week appear under the dispatch section. Free text in a log can hold prompt text or a credential fragment, so a label is printed only when it is on a fixed
list, never because it looks safe. Tasks: smoke, triage, summary, digest, classify, draft, outline, pr-body, issue-draft,
ci-summary, lesson-draft, alert-triage, bots-triage, dotsync-summary, idle-classify, kind-effort-draft, pack-summary,
standards-digest, gap-issue. Local models: gemma4:12b, qwen3.5:4b and llama-guard3:8b. Dispatch models: sonnet, haiku,
opus, fable and unknown. Failure reasons are the ones `llm-local` writes (busy, unreachable, timeout, over-budget,
bad-response, bad-config, bad-input, interrupted, internal) and the admission counters are admit, busy and eviction.
Anything else is counted under `other`, and the report prints how many distinct labels were classed that way, never
their text. The files are opened by walking each directory from the home directory with `O_NOFOLLOW`. The home directory
must be an absolute path and not a symlink. Every directory and file on the way must be owned by you and not writable
by others; a group write is accepted only when the group is yours and private (no other member and no other account has
it as its primary group; a lookup error counts as not private). A file that is not regular is not read either. In each
case the report says so with a fixed message, never the path. A call id counts as known only from a call row that
validates (timestamp and status), so a malformed row cannot make a later outcome count as joined. The first valid row
for an id wins, so a process that can append to the log can shadow an id: the report is a baseline over a log your own
tools write, not an audit trail. The report ends with a MISSING DATA section naming what the
records still cannot say (which brief made a call, tokens saved, outcomes for calls from before the typed records) and the
one-line change that would record it. The exit code is 0; `--days` outside the range is an error.

### What the local model is for

Keep private or sensitive inputs and outputs on `llm-local`, even during an outage. Classify them before
dispatch. The guard checks declared sensitivity and cannot infer it reliably from prose. If the local model
cannot do the task, stop. The cloud choices below apply only to non-sensitive material.

Use `class: text-local` for CI and log digests, triage, bulk summaries and repetitive drafts to save tokens.
For complex technical specs, architecture or security prose, or tight user-facing copy, a frontier model
can go first. Give a reason such as `local-llm: n/a - quality: user-facing copy`. A tiny edit can use
`local-llm: n/a - mechanical: one-line correction`. Exit 75 means busy. Retry or wait.

From the maintainer's measurements (issue #372, 2026-11-07): most agents skipped the local model when it was optional, and
the two that used it got a false technical claim and invented content. So it is for structure and first-draft prose that a
paid model or a person then checks, and not for facts.

| Task type | Local model? | Notes |
|---|---|---|
| Issue triage digests, classification (kind, priority, effort drafts) | yes | code does the grouping and counting; the model writes prose over a structure that is already correct |
| Summaries of logs and CI output | yes | the agent checks it against the source |
| Pull request body and commit message drafts | yes | the agent verifies every claim |
| Outlines and lesson first drafts | yes, to be fact-checked | never published unchecked |
| Embeddings and search | yes, as a separate executor | `local run` is generation only |
| Facts about a system, a protocol or a product | no | a MINIX behavior was misstated and an RSA key pair for TCG OPAL was invented |
| Code, and anything that changes state | no | uses Antigravity or Codex for eligible work |
| Security and adversarial review | no | always the cyber-program tier |

Model and prompt shape: `gemma4:12b` at 131072 for longer inputs and `qwen3.5:4b` at 8192 for short ones. Send exactly the
`num_ctx` the model is loaded with, and `think=false` for cheap text tasks. In DoIA and dotfiles briefs, start the local step on its own line
with the command, for example `local-llm: llm-local draft the issue summary`. The agent verifies every claim.

## Spend report

`safo spend [--week ISO-WEEK|all] [--baseline PATH] [--json PATH]` is the weekly weighted token-spend report with a stored
baseline: read-only, counts only. Weights, inputs, the baseline file and bounds are in [Spend report](spend-report.md).

## Routing

`safo route <shape>` applies the rules in `agents.yaml` (see [Routing](routing.md), generated from it) to the live headroom:

- The command skips agents over their configured thresholds and prints the reason.
- A reviewer is chosen who is not the author and is not short of headroom.
- Unknown headroom never blocks; it is printed.
- The output ends with the value to put on the card's Agent field.

The December 19, 2026 routing policy uses Antigravity and Codex for ordinary implementation and review.

1. Keep private or sensitive material local only. Start bulk summaries, triage and drafts locally.
   For non-sensitive work, explain any quality or mechanical reason for direct cloud routing.
2. Use Antigravity for small mechanical changes and Codex for specified or integration work.
3. Have the other agent review the change independently. Codex also reviews local drafts.
4. Follow the dedicated security routes for risky work. Adversarial review requires the approved cyber tier.
5. The lead frames decisions for the maintainer. Opus and Fable require approval for each use.

## The local LLM

An Ollama endpoint is the cheapest agent and the least safe to use carelessly: a GPU keeps models resident for other services,
and asking for any other model, or for the same model with any other `num_ctx`, makes Ollama load something and can evict a
resident. So an endpoint lists the models `safo` may ask for, the `num_ctx` each resident model is loaded with
(`loaded_num_ctx`), a default `think` setting and its `protected_models`; `safo route` and `safo local run` never send a
request that would load a different model or use a different `num_ctx` (a cap applies only on an endpoint with no protected
models), use an endpoint only when the probe finds it reachable, never route to a guard model (the safety model of a production bot), and prefer an endpoint that
is not shared with production. If nothing fits, or the endpoint goes away mid-request, nothing is sent elsewhere: the command
names the fallback and exits 1. If the endpoint answers with a different model than routing chose, or names none, it
drops the answer, writes no outcome and exits 3 (see [the outcomes log](#the-outcomes-log)).

Real endpoints never go in the repository. `agents.yaml` carries placeholders (`ollama.lan`); put the real ones in
`~/.config/safo/agents.local.yaml` (git-ignored), which is merged over it key by key.

Measured on 2026-10-07 evening, on two GPUs with an endpoint pinned to each card: a 16 GB card keeps a resident 12B general
model (`num_ctx` 131072) and a resident small 4B agent model (`num_ctx` 8192), and an 8 GB card keeps a resident safety model
(`num_ctx` 8192) that a moderation bot uses in production. All three are protected. The small model gives 58 to 116 tokens a
second; the 12B model generates about 50 tokens a second, and one sentence cost about 436 evaluated tokens because it thinks by
default. Cheap tasks send `think: false`, which is the endpoint default here. On a multi-GPU NVIDIA machine, Ollama's Vulkan
backend ignores `CUDA_VISIBLE_DEVICES` and spilled models onto the wrong card until `OLLAMA_VULKAN=0`.

An on-demand embedding model (`embed-small` here) loads on the 8 GB card beside the resident safety model without evicting it.
Measured: the safety model stays fully on the GPU, and the embedding model sits partly on the GPU and partly on the CPU, with
about 1.1 GB of VRAM left. It is loaded with a short `keep_alive` and its own `num_ctx`, never the safety model's.

Short-text shapes (commit-message drafts, CI-log and test-output summaries, changelog fragments) are pinned to the small 4B
model at its own `num_ctx`; long ones (issue triage, docs proofreading) use the 12B model. If your local file replaces the
endpoint list and a pinned model is missing, the shape falls back to the endpoint's first allowed model and `safo route` and
`safo local run` print a warning instead of failing.

A rule, 2026-10-07: code does the grouping and the counting, and the local model only writes prose over a structure that is
already correct. A model that miscounts or regroups puts a wrong number or the wrong card under the maintainer's name, and
a draft is cheap to check only when the structure is not the model's. `safo status --post` follows it: the groups and the
counts come from the board's fields and code renders the count sentence. The model sees four counts and no titles; it may
append only one exact approved prose clause, or nothing.

A local answer is a draft. It is logged with zero review rounds and an independent reviewer checks it before anything lands. It is
never used for a security decision or for code that ships without review. The 12B model drafted a triage (kind, priority,
effort) of 114 issues in minutes, at zero cost, and also misspelled repository names in ids, gave the same CVE different
priorities in two repos, and asserted "false positive" verdicts it could not verify: apply only the field values a reviewer
checked, never its verdicts.

## The outcomes log

One JSON line per finished task: `date`, `card` (a GitHub URL or null), `agent`, `shape`, `review_rounds` (review passes, the
passing one included), `findings` by severity (`critical`, `important`, `minor`, `unrated`), `tokens` and `requests` when
known, and a one-line `note`. Two optional fields make agents comparable on cost against rework: `model`, the underlying
model of the run (for example `claude-sonnet-5-5` or `gpt-5.4`; a model label: letters, digits and `. _ : -`, with single `/` between parts, at most 128, so `org/model:Q4_K_M` is fine; it is a label and never used as a path), and
`credits_used`, the whole number of credits or premium requests the run consumed (0 to 10^12). Leave either out, or use
null, when it is not known: records without a model or credits stay valid, and the seed file has none. They are written
only when set, so an older line is unchanged. Any other key is refused, and so is a key repeated in any object of a
line (JSON would silently keep the last one); the error names the key and the line. A session or state file read by the
meters and hooks with a repeated key is treated like any other malformed line: skipped, not guessed at.

`safo outcome add` appends one after checking it; add `--model gpt-5.4 --credits-used 12` for the two optional fields.

Four more optional fields record how the task went, all whole numbers or a fixed word, never free text:
`outcome` (`accepted` or `abandoned`; see the strict rule below),
`attempts` (1 to 100), `intervention_minutes` (0 to 10080) and `defects_after_approval` (0 to 10^12). Flags:
`--outcome`, `--attempts`, `--intervention-minutes`, `--defects-after-approval`. A task that was dropped is logged with
`--outcome abandoned`; a task with no record at all stays invisible, because SAFO cannot see it from a local file.
`intervention_minutes` is **self-reported by the maintainer at acceptance**; it is never derived from timestamps, which
measure elapsed time, not attention. Any report built on it has to say how many records carry it. A bad value writes
nothing and exits non-zero; a line without these keys is unchanged. A log that uses the new keys is **not readable by
an older safo**, which refuses unknown keys: do not downgrade across it, or move the lines aside first.
An `--outcome abandoned` record gets `review_rounds` 0 unless you pass one (no review pass is invented). Abandoned
records are **not counted** in `usage --report` (they are listed apart as `abandoned: <agent> <n>`, and under
`abandoned` in `--json`), in the `outcomes:v1:` evidence metrics, or toward promotion (`qualify` rejects them as
`abandoned task`); that holds until a report defines how to read them. Old records without `outcome` count as accepted.
The `outcome` rule is strict: a line with **no** `outcome` key is a legacy record, accepted by definition, and reads
back unchanged (SAFO never rewrites a ledger line). A line that **has** the key must say `accepted` or `abandoned`:
`"outcome": null`, a number or an unknown word is invalid and the line is refused, because "cannot tell" must never
count as an accepted task. An abandoned task has no acceptance, so `--intervention-minutes` and
`--defects-after-approval` are refused with `--outcome abandoned`. Integer flags take ASCII digits only (no `+`, no
spaces, no Unicode digits). `outcome add` and `local run` append only when the log's last line is a complete valid
record; a torn last line (an interrupted write) makes them refuse and change nothing, so you can inspect it. `local run`
also refuses, before sending anything, a routed model name that cannot be recorded as a model label.
`safo local run` writes the routed model into the `model` field, but only after the endpoint's
answer reports that same model (an implicit `:latest` tag is ignored; any other difference in name, tag or size is a
mismatch). A mismatch, or an answer that reports no model, drops the answer, prints one escaped line naming both
models, writes no record and exits 3. If the routed name is not a valid model label (for example longer than 128
characters), `local run` refuses before sending anything: nothing is generated or recorded, and the error shows the
name escaped and capped.
`safo usage --report` summarises a month per agent: tasks, how many needed fixes, review rounds, findings, tokens. It then
adds a table per agent and model: runs, review rounds per run, the share of runs that needed fixes, findings by severity,
credits used in total, and credits per run, per run that needed no fixes and per run that needed fixes. Rows without a
model are grouped as `unknown`, sorted by agent and then model. The credit averages count only runs with credits recorded
and show `unknown` when there are none, so a missing figure is never read as zero. `--json` carries the same table under
`models`. [Lessons](lessons.md) cite it.

The log is **SAFO's private file** (mode 0600), and SAFO must be its only writer. Every append rewrites the file
atomically under a lock (a new file replaces the old one), so a crash or kill can never leave a torn ledger. The cost: a
program that holds the log open, or writes to it, while SAFO appends is writing to the replaced file, and **its bytes are
silently lost**, with no error on either side. Edit or inspect it only while no `safo` command is running, and reopen the
file afterwards. A line longer than 16 KiB is not a record: it is refused on read and on append, naming the line.

The seed, [examples/outcomes-2026-10.jsonl](../examples/outcomes-2026-10.jsonl), is one measured day.

## Enforcing routing with hooks

A rule that the lead has to remember is a rule that gets forgotten when the day is busy, so `safo hooks` makes Claude Code
enforce the routing rules in `agents.yaml` instead. `safo hooks install` adds three entries to a Claude Code
`settings.json`, keeps the ones already there and is safe to run again. A session-start probe asks each local LLM
endpoint what is loaded and tells the session whether it is reachable. A Bash merge hint advises on direct
`gh pr merge` calls; `safo hooks status` reports `merge hint: installed` or `merge hint: absent`. A guard runs before
every Agent dispatch and checks the brief:

- Set an explicit, known `model`. A missing model triggers `no-model` on an ordinary dispatch.
  `inherit`, an unrecognized name or a fork with no model triggers `unknown-model`. In block mode
  the guard denies these unknown models even with an approval token.
- In token mode, a known model marked `approval_required` needs `hooks.approval_token` from
  `agents.yaml` in the brief after the maintainer gives approval.
- Name a local step or give a specific reason for skipping it. Only a fresh confirmed outage permits a
  timestamped text exception such as `local-llm: n/a - outage 2026-12-18T15:00:00Z`. Intentional direct
  routing uses its own reason. See [guard rules](hooks.md) for stale probes and approval requirements.
- The brief has a line of its own, `issue: owner/repo#123` (or a Jira-style `issue: KEY-123`), naming an issue that exists and
  is open. No hidden work: file the issue and put it on the board first ([No hidden work](no-hidden-work.md)).

Start in warn mode, the default: the guard reports a broken rule and lets the dispatch go. After a few days of reading
`safo hooks status` and `safo agents-status`, switch with `safo hooks mode block`, and the guard denies a dispatch that breaks
a rule. The guard is a speed bump and an audit trail, not a security boundary: whoever writes the brief can type the token, so
the token is not proof of approval (see [safo hooks](hooks.md) for the details and the known limits).
It logs the decision, the model and the rules broken, never the brief, and a hook that hits an error of its own lets the
dispatch through, because a broken guard that blocks work is worse than none.

The `safo-askpass` helper supplies key approval signing prompts; `safo-askpass --selftest` tests its dialog without signing. Its resolver checks the executable beside the interpreter for ownership and write permissions, and never searches the caller’s path.
On 2026-12-08 the installed ssh manual, OpenSSH_10.6p2 Debian-1~bpo13+1,
OpenSSL 3.5.10 1 Dec 2026, documented askpass selection: never disables it,
prefer favors it over the terminal, and force uses it for passphrases regardless
of DISPLAY. The installed key generator manual describes passphrases; its binary
contains PIN and passphrase prompt strings. Classification from those strings is
inferred. Linux prefers zenity then kdialog, macOS uses osascript, and supported
systems fall back to a terminal; Windows uses PowerShell on a best-effort basis.

For key management, use `--print-script` to review without applying. The command displays the script for terminal confirmation and passes it directly to sudo in memory. It locks the update, verifies a backup, replaces the trust file atomically and checks the result after sudo exits. See [key management](wiki-key-management.md) for labels and lockout recovery.

Key changes rely on the sudo password and typed confirmation; the hardware key does not protect these changes. A program running as you with passwordless sudo or a live sudo ticket on the same terminal can already do anything as root. The commands refuse passwordless sudo unless you explicitly accept it and type the required phrase. The preflight tests the same shell command used for the update, with empty input. The update script resets its command search path and shell environment before running tools. If no key is held, use the token method when policy permits, or make a root edit following the [recovery guide](key-approval-recovery.md).

Run `safo approve doctor` to inspect key readiness, policy, recovery guidance and the sudo preflight without changing key files. Warnings do not change its exit status; failures return nonzero.

## Recovery

See the [recovery guide](key-approval-recovery.md) for lost or unavailable keys.

Run `safo approve setup` at a terminal to choose the approval method and enroll security keys. The wizard recommends a spare on a different physical device stored apart and finishes with the readiness checks. The token method is weaker: a typed word does not identify who entered it.

The method report notes environment overrides. Changing the method refuses them unless `--file PATH` explicitly selects an existing absolute regular file. The local override file in the home config directory is checked with the selected base; preview with `--check`.
