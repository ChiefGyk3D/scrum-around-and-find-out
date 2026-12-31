# safo hooks

`safo hooks` checks the routing rules in `agents.yaml` at session start and before dispatch.
For Antigravity CLI, see [safo-agy-hook](antigravity-hooks.md). References to Claude Code and
`settings.json` here describe the legacy hook protocol. See [Configuration](configuration.md)
for repository `data_class`, the three DLP axes and config precedence.

The guard leaves an audit trail. Anyone who writes a brief can type the approval token,
including a model acting on a prompt injection. The guard alone cannot establish who approved a dispatch.

| Command | Hook event | What it does |
|---|---|---|
| `safo hooks install [--settings PATH] [--mode warn\|block] [--command safo]` | none | Merges the hooks into a `settings.json` (default `~/.claude/settings.json`). Keeps every other hook and setting, is a no-op when run again, keeps a private backup before it replaces the file, and refuses to overwrite a file that changed while it worked (bytes, or the file itself: device, inode, size and modification time are checked again just before the replace, so a rename-over with identical bytes is caught too, with `settings changed while installing`). `--dry-run` writes nothing. |
| `safo hooks probe` | SessionStart | Asks each Ollama endpoint in `agents.yaml` which models are loaded (two bounded GETs, never a generate), saves the answer and tells the session whether the local LLM is reachable. |
| `safo-guard` (or `python3 -m safo.guard`) | PreToolUse, matcher `Agent\|Task\|Bash` | The guard's own entry point, the command `install` writes (see [The guard's own entry point](#the-guards-own-entry-point)). Checks each subagent brief against four rules (below), and each Bash call of the lead against the lead-never-waits rule (the fifth). Two more rules cover Gemini (the sixth and seventh, which deny in every mode). A rerun of `install` moves an older `Agent\|Task` matcher to this one. |
| `safo-merge-hint` | PreToolUse (Bash) | Advises using `safo-ship` and `safo-threads` for direct `gh pr merge` commands; always allows the command. |
| `safo hooks mode warn\|block` | none | `warn` reports a broken rule and allows the dispatch (the default); `block` denies it. |
| `safo hooks key-gate-active` | none | Read-only probe: succeeds only with the effective key method, a valid policy, an installed dispatch guard, and a readable non-empty key roster. Success prints `key-gate-active: yes` on standard output; failures print no standard output and give one reason on standard error. |
| `safo hooks status [--session ID --agents PATH] [--settings PATH] [--since WINDOW] [--client auto\|claude\|antigravity\|codex] [--repo OWNER/NAME] [--rule RULE] [--json]` | none | Which form of the guard hook is installed (`new`, `legacy`, `mixed`, `absent`, `ineffective`, `unknown`), the mode, the retained or window-filtered counts, the health of the hooks and of the last probe, with optional uniform `--json` output (see [Observability](observability.md)). |

A new top-level `safo` command (a new mode) must also be added to the `TOP_LEVEL_COMMANDS` tuple in `src/safo/modes/hooks.py`. The guard reads that tuple instead of importing the mode registry, so a command missing from it is read as a stray word after `hooks`. A test (`test_the_static_top_level_commands_match_the_real_registry`) fails when the tuple and the registry differ. The tuple is guard code: change it only with the owner's explicit OK (see [`safo-wait-ci`](ship.md)).

The probe also runs the runner's read-only status command when `SAFO_RUNNER_STATUS` is set (a command line, no shell, 8 s; for example `ssh <host> status`). Exit 0 is reachable, exit 75 is busy (retry or wait, no notice), any other exit, a command that cannot start or a timeout is not seen. Unset or blank means not applicable, never an error. When the local LLM or the runner is not seen, the session line tells the owner to be told that turn, before troubleshooting or any workaround, and to be asked four choices: yes (continue without it, temporary, scoped to named tasks), no, retry, troubleshoot. A hook line is not approval (#462).

A fresh unreachable probe also emits the NOT SEEN reminder for each Agent, Task, and Bash call, including a clean dispatch.

The text of an Agent brief is read with the same rules as a Bash command, except for one: the rule that needs no provider word on the page (a risk option or action on a line whose command is built by an expansion) becomes an adjacency rule, so `$HOME`, backticks or a regex in a sentence are not a command (#1059). In a brief, a line is blocked when a word built at run time (an expansion, a brace list, a command substitution, a backtick span, a spliced quote) is directly followed by a risk option or action; when a built word and a risk option (`--paid`, `--approval`, `--max-usd`, `--cap`, `--job`) are anywhere on the same line, in either order (`set -- --paid; "$BIN" "$@"`), or a `--` word is itself built or spliced beside one; or when a risk option or action sits inside the built word (`$(approve)`). Risk options are matched both as written and after every quote and backslash is removed, so `--pa"i"d` counts as `--paid`; a built word is still found on the line as written, and the adjacency check for a bare action also runs on the dequoted line, so `$BIN as"k"` counts as `$BIN ask`. Expansions glued inside an action word are collapsed too: `$'..'` and `$".."` become their text and any other glued expansion (`${E}`, `$(..)`, `$X`, a backtick span, a brace list) may stand for any letters, so `$BIN a$'s'k`, `$BIN a${E}sk` and `$BIN as$X` count as `$BIN ask`; a sentence such as "use $BIN as$HOME today" is blocked, an accepted fail-closed cost. Not read, and stated residuals: a variable that holds the whole option (`$BIN $FLAG`), and single-dash forms assembled at run time (`-$X`, `$(echo -- paid)`). A bare action word after the built word counts only when adjacent, so "use $VAR then ask the team" passes and `use $VAR ask` does not. A sentence that holds both an expansion and a risk option, such as "Keep $HOME in the docs for --job scheduling.", is blocked: an accepted fail-closed cost, with no context logic to rescue it. Nothing in a denial repeats brief text: it names the line and the length of the matched word. More residuals that are not read: arithmetic `$((..))` and process-substitution `<(..)` forms, a risk word on another physical line than the built word, and a risk word spelled with a shell glob (`[p]aid` where a file named `paid` exists), which the Bash path does not read either. Everything that names the provider (the wrapper, the broker client, the vendor host, an SDK, the paid config) is still caught by the other rules.

Each guarded Agent, Task and Bash call repeats the owner notice while a fresh probe confirms the local LLM is unreachable; it stops when the probe reports recovery (#911). For Bash calls, the reminder follows the decision checks only on an allow; a denial carries no reminder. The lookup is best effort, uses at most 1.5 seconds and at most a third of the remaining deadline, skips when less than 0.1 seconds would remain, and read failures stay silent.

Session limit of the runner probe (#462): the probe runs the status command in its own process group. On timeout it kills that group and waits, for a short bounded grace, for the group to empty. A descendant that starts a new session (for example with `setsid()`) leaves the group, so the probe cannot see or kill it, and it may outlive the probe; a leader that exits 0 still reads as reachable. The status command is trusted operator configuration, set in the owner's own session environment with the same trust as the shell, and "reachable" means its exit code. A status command should not start detached background processes.

A line `safo hooks guard ...` from an earlier install is the legacy form. It keeps working (see below) and `install`
migrates it.

## Reading a denial

Start with the `[category=...]` tag. [safo-rmguard](rmguard.md) and the Antigravity adapter use
fixed diagnostic labels so you can report a failure without copying a command, a path or a helper value.

| Category | What to check |
| --- | --- |
| `git-credential-helper` | Check the helper configuration and executable search path with `safo doctor`. |
| `git-context`, `git-cwd-indirect` | Check the repository, working directory and linked worktree registration. |
| `shared-zone`, `agent-root` | Check the exact target. The owner handles removal of agent directory roots. |
| `guard-missing`, `guard-not-executable` | Check the installed launcher and its permissions. |
| `guard-timeout`, `guard-json` | The guard timed out or returned invalid JSON. Check the installed hook chain. |
| `guard-deny` | The guard denied the call. The adapter withholds the guard's raw reason. |

Run `safo doctor` inside the affected checkout. Even if the command exits zero, check whether
the Git credential helper and hook binary preflight checks each report `PASS` or `WARN`.

The Git check reads system, user, environment and repository settings, including linked worktree
configuration. It warns about repository includes and repository-level credential helpers.
The hook check reads configured launchers, follows executable links and checks ownership and
execute permissions. A warning identifies the client, command number and binary position when available.
Each check has its own two-second limit. Neither executes the commands it inspects.

A `WARN` from either check is advisory. A pass alone cannot prove a hook is installed or runs.
Use [safo doctor --hooks-e2e](hooks-e2e.md) to exercise the installed binaries with offline fixtures.

## The guard's own entry point

The hook runs `safo-guard`, or `python3 -m safo.guard`, never `safo hooks guard`. The guard is a short-lived process
and the old form had to guess from a garbled command line whether it was the guard (fifteen review passes on PR #116
each found another line that skipped the verdict). The new entry never parses subcommands: it reads only `--agents` and
`--agents-local` (`--opt V` or `--opt=V`, the last one wins, an empty value is absent, a value that starts with one dash
is a path, a following word that starts with `--` is not taken as the value) and ignores every other word, `--help` and
`--version` included. It uses no argparse, imports no mode, writes nothing to standard error and prints no help. The
event on standard input gets its verdict through the same code as before and the process ends exactly once, inside the
deadline. A command line it cannot make sense of changes nothing about that: the event is still read and judged with
default configuration discovery and the block semantics; only an unreadable event takes the cannot-tell path (the
visible degraded allow).

`install` writes the launcher you chose, resolved the same way: `safo` gives `safo-guard`, `python3 -m safo` gives
`python3 -m safo.guard`, and the absolute path of a safo executable gives the `safo-guard` script beside it (which must
exist). `--agents` and `--agents-local` follow as before. A rerun of `install` replaces an existing legacy
`safo hooks guard` line with the new one, in place, and touches no other hook; a legacy line with a different launcher
is still a "migrate by hand" refusal. `safo hooks status` shows the installed form: `new`, `legacy`, `mixed` (both), `absent`, or `unknown` (the file cannot be
read as settings). The wrapped command `command -v safo-guard >/dev/null 2>&1 && exec safo-guard || exit 0` (which
lets a session start when the entry point is missing) is read as the `new` form (#615); only that exact shape counts,
with the direct form after `exec` (`--agents` tails as for the plain form). The program probed must be the program run,
and the command inside is plain text (no quotes, escapes, control characters, glob or shell syntax); any other shape is
a foreign command. `install` never writes the wrapper but keeps one it finds, updating the agent paths inside it
when it wraps the same program as the line install would write (#397); a wrapper around another form, such as the
legacy `safo hooks guard`, is kept exactly as found, never rewritten into a probe of one program and a run of another; status and install share one function (`unwrap_guarded`) for this. It counts an entry as the guard by the SAME rule `install` accepts one (one function,
`entry_problems` in the hooks module of the safo package): the type is `command` and the matcher is `Agent|Task|Bash` (or the older
`Agent|Task` that `install` migrates). A guard-shaped command under another matcher (`Read`, empty, a regex that
leaves out Agent) or another type (`prompt`, `agent`, none) would never run, so status says `ineffective (wrong
matcher, wrong type: ...)`, never `new` or `legacy`; `install` refuses the same entry as ambiguous, to be fixed by
hand. An ineffective duplicate beside a working entry is also `ineffective`, and names the working form after
"another entry is effective". A command that is not a string is not a guard entry at all (`absent`).

Legacy routing (`guard_words` in `safo.modes.hooks`) stays exactly as it was for lines already installed, and is frozen:
it is not extended. Changing the code does not touch your live `settings.json`; re-installing the live hook is a separate
step you run yourself after the release (`safo hooks install`, then `safo hooks status`).

## The four rules

1. **An explicit, known model.** A brief with no `model` is flagged (`no-model`). A model counts as explicit only when it
   is an exact id or model name of an agent in `agents.yaml` (or a full `claude-<family>-<version>` id of one). `inherit`,
   any unrecognized name and a fork with no model resolve to a parent model the hook cannot see, so they are flagged as
   `unknown-model` even with an approval token. In every guard mode, including `warn`, the guard denies the dispatch. The log
   records the model as `unknown`, never the value that was sent.
2. **The approval token.** A known model that `agents.yaml` marks `approval_required` needs `hooks.approval_token` in the
   brief, found however it is cased or wrapped. Put it there only with the maintainer's recorded OK. **The token is a
   speed bump against accidents, not proof of the maintainer's approval**: it travels in model-written text, so a
   prompt-injected model, or any quoted source material, can forge it. `block` mode therefore does not prove a human said
   yes; it only makes forgetting visible.
3. **Name a local step or explain why you skipped it.** Keep private, sensitive, or unclassified material on `llm-local`.
   External dispatch requires a trusted classification at the dispatch boundary (via `--data-class`
   on wrappers/CLI or `repos:<owner/repo>.data_class` in `agents.yaml`) and an allowed provider under
   `dlp.provider_allowlist`; absence, unlisted repositories, or disallowed providers fail closed as `local-only`
   even in warn mode.
   A brief header `data-class: private` or `data-class: sensitive` downgrades the effective classification (one-way,
   never upgrades): under the default fail-closed `dlp.provider_allowlist` (`private: [local]`, `sensitive: [local]`)
   both block external dispatch even in warn mode; if `dlp.provider_allowlist.private` explicitly permits paid
   zero-training cloud providers, `data-class: private` evaluates against that `private` allowlist (denying any
   disallowed provider even in warn mode), while `data-class: sensitive`, secret shapes, and configured private terms
   always block external dispatch even in warn mode.
   Start a separate line with `local-llm: llm-local` or `local-llm: safo local run` to name a local step; any negation or
   skip instruction anywhere in the step statement invalidates it.
   A local step in a cloud brief can refer to work on local files. Keep the material itself out of that brief.
   For non-sensitive tasks, use a specific reason such as `local-llm: n/a - quality: architecture specification`,
   `local-llm: n/a - mechanical: one-line correction` or `local-llm: n/a - code and implementation work`.
   Put the reason on the same line as the dash. Blank reasons fail.
   A deliberate quality or mechanical choice never counts as an outage. For text work displaced by a fresh
   confirmed outage, use a line like `local-llm: n/a - outage 2026-12-18T15:00:00Z`. The log records
   `outage_exception` as a boolean. This grants no workaround approval. Code still needs a reason.
   With stale or unknown probe state the guard skips the missing-step check and grants no outage exception.
4. **No hidden work.** A brief carries a line of its own, `issue: owner/repo#N` or `issue: KEY-N`, naming an issue that
   exists and is open (`no-issue`, `issue-unusable`, `issue-unverified`). A GitHub issue is checked over REST with a read-only
   `gh api repos/OWNER/REPO/issues/N` (its own rate-limit counter), then `gh issue view` (GraphQL) only if REST gave no
   answer; an open issue is remembered for five minutes. In `block` mode a lookup that fails on both denies and the
   denial names which source failed. Nothing is exempt unless `hooks.tracking_exempt_repos` lists the
   repository, or the trusted tool-call envelope proves a built-in host-enforced read-only subagent (`Explore` in
   Claude Code, `research` in Antigravity, exact case; `hooks.read_only_subagent_types` can only narrow or disable via
   `[]`) carrying an explicit own-line `issue: n/a - read-only inspection` marker outside fenced code blocks (logged as
   `"read_only_issue_exempt": true`; write-capable, custom, and CLI wrapper dispatches always fail closed). See
   [No hidden work](no-hidden-work.md).

   The five-minute cache (`issue-cache.json` in the state directory) is trusted only when it provably is ours, and a
   cache that fails any test is a miss that falls through to the REST check, never a pass: the state directory must be
   owned by you and not writable by others; the file must be a regular file (no symlink, no FIFO) opened without
   following links and judged on the open descriptor: owned by you, no group or other write bit, at most 64 KiB; an
   entry must name exactly that repository and issue number and be no older than five minutes and not from the future
   (no clock-skew allowance). It is not bound to a session or to the configuration, because the entry says only that an
   issue was open a moment ago and a same-user writer could forge any such binding. It is read under the hook's
   state-I/O bound and skipped when under one second of the hook's budget is left. The write happens after the verdict is
   out, inside the post-delivery worker (temporary file in the same directory, an atomic rename, no fsync); a skipped, failed
   or cut-off write never changes the verdict.

## 3-axis DLP policy (`dlp:` and per-repo path overrides)

`agents.yaml` (and `agents.local.yaml`) support an optional top-level `dlp:` block and per-repository path lists
under `repos.<owner/name>:` (`safo.dlp_policy`, #1291). When omitted, every default preserves fail-closed local-only
behavior for `private`, `sensitive`, unlisted, and unbound repositories.

```yaml
dlp:
  default_data_class: private          # private (default) or sensitive; never public or internal
  provider_allowlist:
    public: [local, claude, codex, antigravity, gemini-free, kimi, subq, copilot, chatgpt]
    internal: [local, claude, codex, antigravity, copilot, chatgpt]
    private: [local]                   # optional paid zero-training tiers; never free/overflow tiers
    sensitive: [local]                 # strictly local only (cloud providers are rejected)
  rule_strictness:                     # block | warn | off for non-immutable policy rules only
    public:
      research-route: warn
  classifier:                          # optional; Tier-0 deterministic DLP works 100% offline
    enabled: false
    endpoints: []
    on_unavailable: degrade_to_deterministic   # degrade_to_deterministic | fail_closed | prompt_owner

repos:
  owner/mixed-repo:
    stage: development
    data_class: private
    private_paths: ["ops/**"]
    sensitive_paths: ["secrets/**"]
    public_paths: ["assets/public/**"]
```

Security invariants enforced in schema validation and at runtime:

- **Axis 1 (provider allowlist matrix)**: `sensitive` accepts only `local`. Public-only pools (`gemini-free`, `kimi`,
  `subq`) are rejected on `internal`, `private`, and `sensitive`. Unbound sessions and unlisted repositories stay
  strictly local-only even when `provider_allowlist.private` enables paid cloud providers.
- **Axis 2 (per-class rule strictness)**: Only non-immutable policy rules (`no-local-step`, `no-issue`,
  `issue-unusable`, `issue-unverified`, `lead-waits`, `research-route`, `research-ladder`, `pace-route`) accept
  `block`, `warn`, or `off`. Immutable rules (`local-only`, `gemini-paid`, `gemini-material`, `approval`,
  `approval-unavailable`, `approval-required`, `no-model`, `unknown-model`, `secret-shape`, `private-term`,
  `unclassified`) can never be downgraded below `block`.
- **Axis 3 (sub-repo path overrides)**: Patterns must be repo-relative POSIX globs without `..`, absolute prefixes,
  backslashes, or control characters. `public_paths` requires a literal first segment, rejects sensitive segments, and
  is disallowed on `sensitive` repositories. At runtime, symlinks, special files, and multi-link hardlinks on
  `public_paths` fail closed to `sensitive`, and `public_paths` relaxation requires an existing single-link regular
  file (directories and non-existent paths never relax the repo default). Precedence is always `sensitive_paths` >
  `private_paths` > `public_paths` (with `repo_root` verification) > repo default, and prompt headers only downgrade trust.
  When a repository configures `sensitive_paths` or `private_paths`, any dispatch that omits `target_paths` (including
  live Agent/Task hook dispatches) or omits `repo_root` fails closed upfront before glob matching; with `repo_root`,
  symlinks, multi-link hardlinks, special files, and directory targets all fail closed upfront to `sensitive`.
- **Hardware-agnostic 6-state classifier**: Optional model-backed classifiers report one of `disabled`,
  `unconfigured`, `ready`, `busy`, `unavailable`, or `unknown`, and follow `on_unavailable` without ever weakening
  cloud provider restrictions.

## Research rules (warn only)

`research-route` and `research-ladder` flag a brief that asks for a fact about a vendor, product, standard or document
when it goes to an agent type that cannot search, or carries no `research:` line. They never deny, in `block` mode too.
Everything is optional configuration; the defaults are:

```yaml
hooks:
  research:
    route: true               # research-route
    ladder: true              # research-ladder
    report_not_found: true    # `safo handoff shape`
    na_marker: "research: n/a -"   # followed by a reason on the same line
    intent_keywords: [find what, says about, vendor page, check against, verify the claim, advisory, press release]   # abridged
    search_types: [general-purpose, claude, Explore, Plan, claude-code-guide, web-fetch, codex:codex-rescue, ollama:ollama-rescue]
```

See [Look before instructing](look-before-instructing.md) for the rules and the measured case.

## The Stop hook: `research-lead` (warn only)

`safo hooks stop` runs when the lead finishes a turn. It flags a final message that relays a negative or deferred result
about an external fact ("not found", "no statement found", "could not verify", "unverified", "needs your decision",
"ask <vendor> in writing", "I found no source") when the turn contains no web search. It exists because of one
measured failure (2026-11-07): the lead told the maintainer a vendor statement did not exist and asked what to do,
after a delegated agent with no search tool had said "no statement found"; one web search found the vendor's press
release. The warning says: run a web search (list the query) before relaying "not found" or asking for a decision about
an external fact.

It never blocks and never makes Claude continue. It prints only `{"systemMessage": ...}` and writes a guard-log row
(rule `research-lead`, decision `warn`; the row holds no message text). Clean turns write nothing. Any error (an
unreadable transcript, a malformed line inside the 1 MiB window, an event without a string `last_assistant_message`, a
bad event, a broken `agents.yaml`) is an allow with the same fixed degraded notice the other
hooks print, and an `error` row in the log. `stop_hook_active: true` makes it do nothing.

Settings snippet (not installed by `safo hooks install`; add it to `~/.claude/settings.json` yourself, after review):

```json
{
  "hooks": {
    "Stop": [
      { "hooks": [ { "type": "command", "command": "safo hooks stop", "timeout": 10 } ] }
    ]
  }
}
```

Use the absolute path of the `safo` executable if the host's PATH lacks it, as `safo hooks install --command` does.

Configuration, all in the `research` block under `hooks` and all optional (defaults shown, on):

```yaml
hooks:
  research:
    lead_check: true        # research-lead
    lead_phrases: [not found, no statement found, could not find, couldn't find, could not verify, couldn't verify,
                   unverified, unable to confirm, needs your decision, "ask * in writing", found no source,
                   no source found]   # plain text, no case; * stands for a few words
    search_tools: [WebSearch, WebFetch, "mcp__cloudflare-docs__*", mcp__plugin_cloudflare_cloudflare__docs,
                   mcp__plugin_cloudflare_cloudflare__search, mcp__claude_ai_Vercel__search_vercel_documentation]
                            # tool names that count as a search; no case; a trailing * is a prefix
```

### What the Stop payload contains (verified)

- Documentation, read 2026-11-07 (the hooks reference, Stop section): the common fields
  `session_id`, `transcript_path`, `cwd`, `permission_mode`, `hook_event_name`, plus `stop_hook_active` (true when Claude
  Code is already continuing because of a stop hook), `last_assistant_message` (the text of the final response; the docs
  tell hooks to prefer it to the transcript, because the transcript "isn't guaranteed to include the final message at Stop
  time on all versions"), `background_tasks` and `session_crons`. The Stop hook does not run after a user interrupt; API
  errors fire StopFailure instead.
- Output: `decision: "block"` and the `additionalContext` field of `hookSpecificOutput` both make Claude continue (an 8-continuation cap
  applies), so this hook uses neither. The universal `systemMessage` is documented as a "warning message shown to the
  user". That it renders on Stop in a live session is documented only in general terms and was not observed here
  (unverified); the guard-log row is the record that does not depend on it.
- Transcript shape, observed 2026-11-07 in a real session file under `~/.claude/projects/` (shape only; no content was
  copied): JSON Lines, one object per line, `type` one of `user`, `assistant`, `system`, `attachment` and some host
  bookkeeping types. `assistant` and `user` lines carry a `message` whose `content` is a list of blocks (`text`, `thinking`,
  `tool_use` with `name` and `input`, `tool_result`); a person's prompt is a `user` line whose content is a string or has
  a non-`tool_result` block; every line has `isSidechain` (false for the main session; a delegated agent's own calls are
  not in the lead's file, which is what the check needs). One session file was 31 MB with single lines far larger than
  the average, so the hook reads only the last 1 MiB, keeps the last 2000 lines, and skips any line over 256 KiB on purpose (by length, never parsed). The one line the window edge may cut in half is
  dropped; any other line that is not a JSON object is a fault and fails open, because it could hold the only search call.
  An empty `last_assistant_message` is a clean message; a missing or non-string one is a fault.
- The turn is the span after the last person prompt in that window. A window that never reaches a prompt is treated as
  the whole turn.

### Limits and false positives

Handled (the phrase is ignored): inside fenced or inline code, in a block quote, inside double quotes, and on a line
that names a file path, a file with a common extension, `404`, "no such file" or "command not found".

Not handled, so expect some noise: a "not found" about an external fact that sits on a line with a path or `404`
(a missed warning); an unquoted discussion of the phrase itself; a search done by a delegated agent (it does not count,
by design); a search made by a tool not in `search_tools` (add it); an earlier-turn search that the 1 MiB window cuts
off (a false warning); a prompt line over 256 KiB (the turn then reaches back too far, a missed warning); a transcript
that lags the final message (the hook uses `last_assistant_message` for the text, but tool calls still come from the
file); the phrase list is English only. The check judges wording and tool names, not whether the claim is true.

## The fifth rule: the lead never waits

The lead session is a project manager; every wait is delegated ([The orchestrator](orchestrator.md)). A Bash call in the
lead session that waits in the foreground is flagged (`warn`) or denied (`block`) with `lead-waits` in the log and a
message that says to rerun it with `run_in_background` or hand it to a Sonnet monitor agent. The message and the log carry
the rule name only, never the command.

What the guard does not decide is what to do about a hung step. That is orchestrator rule 4, in [The orchestrator](orchestrator.md): if a
standing ruling covers it, act on it and report; otherwise report it with evidence and a recommendation.

A small tokenizer splits the call into simple commands, and a wait counts only at **command position**: the first word
after leading `VAR=value` assignments, the shell keywords `do`, `then`, `else`, `if`, `!` and `{`, and these transparent
wrappers (with their options and operands): `time`, `nohup`, `command`, `exec`, `nice`, `env`, `sudo`, `timeout`,
`stdbuf`, `setsid`, `flock` (its lock operand, or `-c 'command line'`), `ionice`, `taskset`, `chrt`, `unbuffer`,
`xargs` and `parallel` (its command ends at `:::`). Commands are
separated by `;`, `&&`, `||`, `|`, `&`, a newline and subshell parentheses. Arguments are data, so `echo gh run watch`
and `echo sleep 60` are not waits.

| Found | Example |
|---|---|
| `gh run watch` | `gh run watch 123 --exit-status` |
| `gh pr checks` with `--watch` or `-w` | `gh pr checks 12 --watch` |
| `watch` at command position (it re-runs a command until stopped; `watch -g` too) | `watch -n 5 gh pr checks 1` |
| a `sleep`, of any length, in the condition or the body (`do` ... `done`) of a `while`, `until` or `for` loop | `until gh run view 9 \| grep -q completed; do sleep 10; done` |
| `sleep` at or above the **threshold** (10 seconds by default; the sleeps of one command add up; an argument the hook cannot read, such as `sleep $n`, counts as over) | `sleep 120`, `sleep 5; sleep 6` |

A sleep counts for a loop only when it is in that loop, its condition (`while sleep 1; do :; done`) or its body:
`while read l; do echo "$l"; done < f; sleep 1` is a one-second pause after a loop, not a poll.

Quoting decides what is code. Single-quoted text, double-quoted text, quoted heredoc bodies and comments are data.
Code inside `$(...)`, backticks, `${...}` (for example `${value:-$(sleep 60)}`), the body of an unquoted heredoc
(`cat <<EOF` followed by a line `$(sleep 60)`) and the word of a here-string (`cat <<< "$(sleep 60)"`; `<<<'...'`
is data) is scanned, also inside double quotes. The body of `$((...))` and `$[...]` is arithmetic and not a command;
only a substitution nested in it runs (`$(( $(sleep 60) + 1 ))`). Before anything else the scanner removes every
backslash-newline the way bash does: not inside single quotes or `$'...'`, not in a comment (which ends at its
newline), not in the body of a heredoc whose delimiter is quoted; it does inside double quotes and in an unquoted
heredoc body, where a line ending in a backslash is joined to the next one BEFORE it is compared with the delimiter. A heredoc delimiter is read as the
complete shell word, quote-removed, the way bash reads it: `<<EOF`, `<<'EOF'`, `<<"EOF"`, `<<\EOF`, `<<E'OF'`,
`<<$'EOF'` and `<<-EOF` all end at a line that is exactly `EOF`. If any part of the delimiter is quoted the body is
opaque data; otherwise its substitutions run and are scanned. The following also count as code the call runs, so they
are scanned: the string given to `bash -c`, `sh -c`, `zsh -c` (also `-lc`), the arguments of `eval`, the split string
of `env -S` / `env --split-string`, and the command that `xargs` and `find -exec` (also `-execdir`, `-ok`, `-okdir`)
run. The same words as arguments to any other command are data.

A function defined in the call (`name() { ... }`, `function name { ... }`) does not wait by being defined. Its body is
scanned only if the same call later invokes the name at command position; `echo name` does not. A function nested in
another is dormant until ITS OWN name is invoked (`outer() { inner() { sleep 60; }; }; outer` only defines `inner`). A
function body that is not a brace group, such as `name() ( ... )`, is read as live code. A marker comment inside a
dormant body exempts nothing (see below).

**Constructs the scanner will not guess at are their own verdicts.** Each is denied by `block` mode and shown as a
warning by `warn` mode, with a content-free message that names only the kind, and a real marker can exempt it like
any flagged call. All the kinds the rule emits: `gh-run-watch`, `gh-pr-checks-watch`, `watch`, `sleep-loop`,
`long-sleep`, and the fail-closed `unscannable-depth`, `unscannable-brace`, `unscannable-indirect`,
`unscannable-timeout`:

- `unscannable-brace`: an unquoted brace expansion (`{a,b}` with a comma, or `{1..3}`) in a COMMAND word builds the
  command at run time (`{sleep,60}`, `sl{e..e}ep 60`). In an argument (`echo {a,b}`), a group (`{ cmd; }`), `${var}` or
  quotes it is not an expansion of the command and is fine.
  A brace expansion in a wrapper's option, option value or operand counts too, because it changes how many words the
  wrapper takes and so which word is the wrapped command: `timeout {1,sleep} 60`, `sudo -u {root,sleep} 60`,
  `flock {f,sleep} 60`, `taskset {1,sleep} 60`, `stdbuf -i {0,1} sleep 60`, through any chain of wrappers. A brace
  word AFTER the wrapped command (`timeout 5 ls {a,b}`) is just its argument and is fine, as are quoted or escaped
  braces.
- `unscannable-indirect`: the call defines a function AND runs a variable- or substitution-expanded word at command
  position (`f() { sleep 60; }; x=f; $x`). A call that defines no function and uses `$x` stays a documented limit.
  `parallel` is also unscannable-indirect when its template is empty (the commands come from the `:::` arguments or
  from input), when its first word is a replacement string (`parallel {} ::: 'sleep 60'`), or when it has an option
  the scanner does not know (`-I`, `--replace`, `--arg-sep`, `-X`, `-S` / `--sshlogin` / `--ssh`...), because an
  unknown option may take a value that hides the command. The ordinary shapes (`parallel -j 4 sleep 60 ::: 1 2`)
  are scanned.
- `unscannable-timeout`: the scan ran past the guard's own deadline (the same budget as the other lookups); every
  unbounded scanning loop checks it, including the quote, substitution and continuation helpers and the reason check.
  After a timeout a marker is never honored (the reason check also honors the deadline), so the call is judged as the
  wait or `unscannable-timeout` it is. Inputs of
  at most 8 KiB are cached (16 entries); a larger input is scanned once per call and not kept.
- `unscannable-depth`: see next.

**Nesting beyond three levels is its own verdict.** Executable syntax (`$(...)`, backticks, `${...}`, `bash -c` and
`eval` strings) nested deeper than 3 cannot be checked here, so the hook does not pass it silently: it reports
`unscannable-depth`, which `block` mode denies and `warn` mode shows as a warning. The message names the rule and the
limit and never echoes the command. The same applies to a call so deeply nested that the scanner runs out of stack. A
`# lead-wait: ok - <reason>` marker can exempt it, like any other flagged call. Simplify the command, or run it with
`run_in_background`.

Not flagged: `sleep 1` or `sleep 9` in a one-shot command (below the threshold, a pause and not a wait); the words
`gh run watch` in a commit message, a quoted string, a comment, an `echo` or a `cat <<'EOF'` heredoc body.

What the hook reads from the event, and what it does not:

- **Lead or sub-agent.** An event raised inside a sub-agent carries an `agent_id`; the event of the lead's own thread does
  not. The rule skips any event with an `agent_id`, because a monitor agent is allowed to watch. This relies on the host
  adding the field. Evidence that it does: an official Claude Code plugin's hook skips sub-agent events with
  `"agent_id" in data`. It was not observed from a live SAFO session here (see Known limits).
- **Background or not.** The Bash tool's input carries `run_in_background`, which the hook reads from `tool_input`. Only the
  boolean `true` counts: `"true"`, `1` and `"yes"` do not. A command that backgrounds itself in the shell (`sleep 60 &`) is
  not the same thing and is not treated as background (`nohup sleep 60 &` is still flagged; only the payload flag exempts).

Configuration, in `agents.yaml` (everything is optional):

```yaml
hooks:
  lead_wait:
    mode: follow                 # follow (use `safo hooks mode`), off, warn or block, for this rule alone
    sleep_threshold_seconds: 10  # 1 to 3600
    exempt_repos:                # a repository whose lead may wait, with the reason it may
      - repo: owner/scratch-repo
        reason: a throwaway repository where nobody waits on the lead
```

Exemptions are never silent:

- A repository entry without a `reason` (at least 12 characters after trimming) makes `agents.yaml` fail to load, so a
  reasonless exemption is refused outright. It applies to the repository bound at SessionStart, the same binding the
  tracking opt-out uses, and to no other.
- A single call can carry a comment, `# lead-wait: ok - <reason>`, with a stated reason: at least 12 characters, of
  which at least 8 are letters (any script) or ASCII digits, counted after combining marks and zero-width or other
  format characters are removed. `!!!!!!!!!!!!` is twelve characters and no reason; neither is padding with
  zero-width joiners or combining marks, nor full-width, Arabic-Indic or circled digits. The marker counts only in a real shell comment: a `#` that begins a word outside quotes. The same text
  inside a quoted string (`echo 'lead-wait: ok - ...'`, a commit message), inside any heredoc body whatever the
  spelling of its delimiter, after an escaped `\#`, or as plain arguments is data and exempts nothing. The call is one
  decision, so the comment may sit on the wait's line or on another line of the same call. A comment in a function
  body counts only if that function is invoked in the call; in a dormant body it exempts nothing. A marker with no reason, or a
  placeholder, is ignored and the call is flagged; the message says a reason is required. An exempted call is allowed
  and logged as `allow` with the `lead-waits` rule, so exemptions can be counted. The reason itself stays in the
  transcript and is never written to the log.
- A repository exemption in `agents.yaml` follows the same reason rule, or the file fails to load.
- Like the approval token, both are speed bumps: an agent with shell access can type a marker. Their job is to make a
  deliberate wait a written decision. The rule is a speed bump against accidents, not a sandbox: an actor who can
  already run arbitrary Bash as the same user can also edit the guard's config, mode file and logs.

## The sixth and seventh rules: Gemini

Two rules protect money and privacy for the Gemini provider ([Gemini](gemini.md)). Unlike the five above, they deny
**even in warn mode**: a paid step is blocked, not noted (since #287 every paid step is, because the only paid path is the broker, which needs a touch at a terminal), and private material for the free tier
is blocked, not noted. The log records `gemini-paid` or `gemini-material` and never the brief; the denial message names
the missing thing and never repeats the brief's text.

A brief names a Gemini step with a declaration line (`gemini: free ...` or `gemini: paid cap=1.50 approval=ID`), a
`safo gemini ask|approve` command, or the raw vendor host. A free-text mention is not a step. A command is read with the
parser the CLI itself uses (the same options, no abbreviations), so the guard and the CLI cannot disagree about a
spelling; a command that parser rejects is treated as a paid, unapproved step. `ask` takes `--cap USD`, and the wrapper
refuses when its estimate is over it.

6. **`gemini-paid`.** A paid step (`paid`, `--paid`, `tier=paid`, or the paid secret-store config `prd_paid` named anywhere
   in the brief) is refused outright, with a message that says paid use is disabled and names the rule, the line and the class of phrase that matched (a wrapper command, a declaration line, or the paid config name; never the brief's own words or arguments), while the root-owned paid-use switch is off (the
   default; see [Gemini](gemini.md)). Once it is on, a paid step states a cap above 0 and at most 2.50 USD and an approval id whose record exists, carries a valid signature by an
   enrolled security key (see [Gemini](gemini.md)), was signed against a ledger head that is still in the ledger chain, has
   not expired and has not been used (its nonce is not spent in the ledger). A check that raises, or a guard with no approval folder to look in, blocks.
7. **`gemini-material`.** Every Gemini step needs the line `gemini-material: public`. A secret-shaped string (an API key, a
   token, a private key block) anywhere in the brief, or a match for one of the maintainer's private terms (the terms the fixed Gemini config names, by
   default `privacy-terms.txt` beside it, loaded by the same strict loader the wrapper uses; no environment variable
   changes it; read, never written, never repeated), blocks it. A mention that sends nothing (an `approve` or `quota`
   command with no prompt file) does not need the line. The vendor host written out in a brief is blocked too: call Gemini only through the wrapper.

**The messages the Gemini guard emits are written to be safe to quote.** An agent that is denied tends to quote the
denial back in a brief or a command, so each message avoids what the detectors read: no backtick, no command text, no
quotes, dollar signs or escapes, no vendor, key or host name, and no line that opens with a declaration. The rule name
is written `rule gemini-material: ...` or `rule gemini-paid: ...` for the same reason, and the denial is prefixed
`guard hook:`, which names no tool. The messages point to [Gemini](gemini.md) for the accepted forms instead of
spelling a command out. The only things put into a message are fixed phrases, line numbers and counts; text that comes
from a checker, a loader or an exception is never put in. A test collects the message constants and the findings the
brief check returns for a set of representative briefs (including checkers and loaders that fail or return hostile
text), then runs the real detectors over each one quoted bare, in double and single quotes, as a blockquote and as a
list item, and a control shows the detectors still fire on a real step beside such a quote. That is coverage of those
cases, not a proof for every possible input. The detectors are unchanged.

What the guard covers is stated narrowly, because it is a speed bump and the wrapper holds the gates. After folding the
text (NFKD with invisible, combining and control characters removed, NFKC, common Cyrillic and Greek look-alike letters
mapped to Latin), replacing a markdown link by its text and joining line continuations, it treats these as Gemini steps
that must pass the strict check:

- a declaration line in the exact grammar, `gemini: free` or `gemini: paid cap=USD approval=ID` (also as a list item), with
  nothing after the tier but `key=value` pairs, so `Gemini: free tier only` in a sentence is prose;
- a literal `safo gemini <action>` command: a `safo` word, then in the same simple command (no `;`, `|` or `&` between,
  however many flags sit in between) a `gemini` word, then an action word
  (`ask`, `approve`, `quota`), also inside a quoted string. Words are cut the way bash cuts them (single and double
  quotes, a backslash escape): the arguments end at an unquoted `; | & )`, a redirection and its operand are skipped the
  way the shell skips them, and an operator or a shell expansion character inside an argument makes the step unreadable,
  as does a word with a quote or backslash anywhere but its outer edges (`"a"';'`), an operator touching a quoted word
  with no space, and an option-like `--` word straight after the cut. The arguments are read with the parser the CLI uses. A path such
  as `src/safo/gemini.py` or a model id such as `gemini-3.6-flash` is an argument or a name, never a command start;
- these named forms: a `safo` or `gemini` word beside a shell expansion, glob, brace, backtick or `%` and an `ask` or
  `approve` word; and, when the brief names `gemini` and an action anywhere, any line that runs `safo` through `$`, a
  function, `xargs`, `eval`, `alias` or `-c` (so `echo ask --paid | xargs safo gemini` and `alias g='safo gemini'` then
  `g ask --paid` are caught);
- a command built from variables, escapes or substitutions. **No value is ever resolved and no shell is modeled**: a Gemini
  command that is built from variables is blocked by design, and a command made only of literal words stays readable.
  Shell comments are cut off first, the way bash cuts them: a `#` that starts a word (at the start, or after an ASCII
  space, tab, newline or one of `; & | ( ) < >`), outside single quotes, double quotes and `$'...'` words. The cut fails
  closed: when the comment text holds `$`, a backtick, `;`, `|` or `&`, or the text before the `#` holds `$'` or a
  non-ASCII space, the whole line is read. A name counts as assigned when it is set anywhere in
  the brief (`NAME=value`, a prefix assignment, `export`, `declare`, `readonly`, `local`, an array, `printf -v`, a `for` or
  `read` variable), in any order. When the brief names the Gemini surface (`safo`, `gemini`, the vendor host, an SDK, the
  paid config, or words built with escapes), it is unreadable if an assigned name is the command word (also after
  `env`, `do`, `then` and the like), or is referenced on a line that carries a Gemini option or action (`--paid`,
  `--approval`, `--cap`, `ask`, `approve`); or if an escape (an ANSI-C `$'...'` word, a hex, octal or `\u` escape, `printf -v`)
  is the command word or sits on such a line; or if a command segment (the words between `; | & ( ) < >`) holds the word
  `gemini`, the vendor host, an SDK or the paid config and, in that same segment, any variable or expansion. No visible
  option or action is needed for that last rule, so `safo gemini ${X} ${Y}` is blocked. **No Gemini word is needed at all for one more rule**: a Gemini-risk token on a
  line (`--paid`, `--approval`, `--cap` as an option of its own, `approve` as a word of its own, not `--cap-add` or
  `approver`) whose command word is a variable or other expansion (also inside a `bash -c` style command string) makes
  the brief relevant and unreadable. On a line with `--paid`, `--approval`, `--cap` or `approve` followed by an option, **any expansion after the first word of
  the command** makes the line unreadable (NAME=value words before the command are skipped), so no wrapper (`env`, `time`,
  `nohup`, a quoted, backslashed or path-named one) needs to be named or tracked. A brace expansion that bash would perform
  (`{a,b}` or `{x..y}`, nested too, never `${...}`, whose commas and closing brace belong to it alone) counts as a
  possible risk token, and so does any brace in a word that is only partly quoted (a word that is one quoted string is
  not expanded by the shell). A brace expansion also makes an expansion after the first word of the command unreadable, as
  a risk flag does: no word is built or
  enumerated, the line is only scanned once, and a line past the length bound is judged by its marks without being cut. So words built by substitutions, interpreters, `tr`, `awk`, `sed`, a sourced file
  or the environment are caught when the action or flag stands on the page. An expansion that nothing in the
  brief assigned, as the command word or on a line with a Gemini option, blocks when the brief names both `safo` and
  `gemini`. An **unrelated construct** (an array, a function, `eval`, `xargs`, an assignment from an expansion, a shell
  or interpreter `-c`) blocks only beside a `--paid` or `approve` step; beside a free command it is left alone, as it
  is in a brief that names no Gemini command. A line the lexer cannot read that holds an expansion is unreadable.
  Backtick command substitutions are recognized only where a command word or a value would stand and only when they
  start with a common command word (`echo`, `printf`, `cat`, `base64`, ...); markdown code spans are not substitutions.
  Escape-built words make a brief relevant on their own. The false blocks this adds, by design: a brief that names the
  Gemini surface and runs a command through a variable it assigned; a brief with escape sequences that does so; a
  command segment with the word `gemini` and any `$` expansion, even in prose; any brace expansion on a line whose command
  is an expansion (`$BIN ask --{a,b}ccount`) or that has an expansion in an argument (`docker run --cap-{add,drop}=X $IMAGE`); a line with `--paid`, `--approval`, `--cap` or `approve --...` and an
  expansion in any argument (`deploy $X --paid`); a line that starts with an expansion and
  carries `--paid`, `--approval`, `--cap` or the word `approve`; a comment that holds `$`, a backtick, `;`, `|` or `&`
  (read as code); and **here-documents**: their bodies are read like any other lines and are not skipped, because a
  here-document can be fed to `bash`, `sh -s` or `source /dev/stdin` and run, so skipping bodies would be a way around the
  guard; shell examples inside a here-document can therefore false-block an ordinary brief. Time is checked once per line and the
  tracked names are capped at 2000. The message names the construct;
- base64, openssl, xxd, rev or printf escapes piped to a shell; the vendor host in any case; the Google genai SDK; the
  paid secret-store config name. These are looked for in the text before markdown links are rewritten, so a host that
  sits only in a link target is seen. A link to the vendor's documentation (`ai.google.dev`) is a mention and passes; the
  API host (`generativelanguage.googleapis.com`) in a link is the API named and is blocked, like a URL in a command.

### Shell commands (Bash)

The same rules also look at every Bash call, the lead's and a sub-agent's, in the foreground or the background, before
the lead-never-waits rule runs. This is a cheap, fail-closed deny, not a shell model. A command is denied, in every mode,
when it names the vendor API host, the Google genai SDK, the key variable (`GEMINI_API_KEY`), the paid config
(`prd_paid`) or the secret-store project (`image-gen`), or the config `prd` beside `doppler` (the names in
[Gemini keys](gemini-keys.md) and `examples/gemini.example.yaml`). Quotes, backslashes, line continuations and
look-alike letters are removed or folded first, the same views the brief scan uses, so `gen""erative...` is seen. Two
more forms are denied without a name on the page: a word built with escapes (an ANSI-C `$'...'` word, a hex, octal or
`\u` escape, `printf -v`) in a command that also runs a network tool or `doppler`, and `doppler` with any `$` expansion
or backtick. All of this applies to the whole submitted command, wherever the words stand. Nothing is resolved: a
variable's value is never looked up.

**Narrowing (#388): the denial above is the default and is relaxed only on a positive proof.** A finite list of
prefixes and wrappers is not a shell grammar, so the check does not try to find the secret tool in command position.
Instead a small lexer (`src/safo/shellproof.py`) reads the command, and the project name, the paid config, `prd`, an
expansion beside the secret tool and an escape-built word stop denying only in one of two cases:

- **Comments.** The only places those words stand are comments (a `#` that starts a word outside every quote).
- **Allowlisted commands.** Every simple command in the submitted command is one of: `echo`, `printf` (not `-v`),
  `cat`, `grep`, `head`, `tail`, `wc`, `date`, `pwd`, or `gh issue|pr <verb>`, spelled as a plain word. The protected
  words may then stand in any argument, quoted or not, in a path, in a here-document body, or in a `$(...)` that runs
  only `date`, `pwd`, `printf` or `echo`. This relaxes a name check; it does not prove the commands are text-only:
  `cat`, `head` and `tail` read files, which is why a `gh` command that receives stdin (it is on the right of a pipe,
  or has an input redirect, here-document or here-string) is never relaxed.
  `gh` has a verb-specific POSITIVE option list. comment: `-b/--body`. create: body, `-t/--title`, `-l/--label`,
  `--draft`. edit: body, title, `--add-label`, `--remove-label`. review: body, `-c/--comment`, `-a/--approve`. close:
  `-c/--comment`, `-r/--reason`. reopen: `-c/--comment`. view, list and ready: no options. Positional words are numbers
  or branch names, never a URL. comment, create, edit and review need a literal body option. Every value of every
  option must be a known literal: a variable, a braced variable or a command substitution in a body, comment, title or
  label is filled in at run time and is not relaxed (an ANSI-C `$'...'` string is data and counts as a literal). A body,
  comment or title option is not repeated. Anything else is not relaxed: `--body-file`/`-F` (it reads a file or
  stdin), `--attach`, `--template`, `--recover`, the fill options, `--web`, `-R/--repo` and any host selector
  excluded when visible in the command text, editor options, option clusters, `--`, and any option word known only at
  run time. Pipes and `;`, `&&`, `||` between listed commands are fine. Output may go only to standard output, standard
  error or the null device: a command that writes to any file is never relaxed, and neither is a comment-only command
  that does.

  **Limitation, accepted.** The relaxation proves the command TEXT only. The effective repository and host of a
  mutating `gh` command come from the environment (`GH_REPO`, `GH_HOST`) and the repository's own configuration, which
  the guard does not inspect. The threat model for this relaxation is an honest or text-injected model, not an attacker
  who controls the shell environment or the repository configuration.

**Issue 388 shapes, plainly.** Relaxed: protected words in a comment; in a `gh` issue or pull-request command with a
literal body; as a grep pattern or path; in `echo`, `printf`, `cat`, `head`, `tail`, `wc`, `date` and `pwd` to standard
output (a `$(date)` or an escape sequence in them is fine). NOT relaxed: a file-writing here-document (`cat > path
<<EOF`), a commit message (a commit can run hooks or an editor), ripgrep (its options can run a program), `gh` with a
body file, an attachment or another repository, and a long brief line.

**Denied as before** (no proof, so the old rule stands): anything else in the command. That includes a pipe or redirect
or here-string into a shell or an interpreter, `eval`, `source` and `.`, a shell with `-c`, an interpreter with an
inline-code option, a variable whose value is run (`D=...; $D ...`), a command substitution or expansion as the command
word, `xargs` and `find -exec`, any wrapper (`env`, `timeout`, `nice`, `sudo`, `time`, `command`, `exec` and the like), an
assignment prefix (`DOPPLER_PROJECT=... cmd`, `env DOPPLER_CONFIG=... cmd`), a subshell or group, a background `&`, a
line continuation, a control character, a backtick, an unterminated quote or here-document, and every form the lexer
does not model (any parse doubt is a denial). The vendor host, the SDK, the key variable and the broker client module are
never relaxed, wherever they stand, a comment or a commit message included. Each is a regression test in
`tests/test_gemini_bash_narrow.py`; the denying shapes are built from fragments at run time.

**Sanctioned file handoff (#486).** When a body or brief must mention a protected word and the literal-body allowlist
does not cover it, or the text needs shell syntax, write that text to a file with the editor or Write tool and give the
next tool only the path and plain options. For example, use `gh issue create --title update --body-file PATH`, or `-F
PATH`; use editing tools instead of an interpreter here-document. The path-only command passes because it contains no
protected text, not because the guard has been relaxed. `gh issue create` has no title-file option: keep a title plain,
or put a protected word in the accepted literal form, such as `-t '...'` or `--title=...`.

Outside the literal body/title allowlist, protected inline text stays denied: this includes interpreter
here-documents, command and process substitutions, inline text with shell syntax, and every form the guard cannot
classify. Those forms fail closed because the guard cannot establish that their inline text will stay data.

**Not fixed by #388: a long line in a brief.** A brief line over 4000 characters that names the vendor is still refused
unread. A line that is not read cannot be shown harmless (a whole program can fit in it), so that part of issue 388 stays
open; see `tests/test_gemini_long_line.py`.

Nothing is exempt by where it runs: not the wrapper, not a working directory, not a tool name, not this repository.
`safo gemini ...` commands as documented name none of the protected names, so the check does not touch them; a command
that spells the vendor host, SDK or key variable is denied however it is called or wherever it runs (reading this
repository's docs with such a command is denied too; the normal `make check`, `pytest` and `git` commands name none and
pass). A renamed or hijacked wrapper (an alias, a
function, a changed `PYTHONPATH`) is covered only to the extent the protected names appear in the command text. A command
longer than 64 KiB is denied unread as "could not be checked in time": no normalization runs on it, so a hostile length costs
nothing, and the shorter ones are checked against the deadline line by line. The
denial names the rule (`gemini-material`) and a fixed phrase class, such as "the vendor API host or SDK", and points at the
wrapper; it never repeats the command. A command that cannot be checked before the deadline is denied.

**The check's time budget (#615).** The deadline is not fixed. It starts at 3 s (it was 1.5 s) and grows with the
one-minute load average per core, `3 s x load / cores` when that is above 3 s, up to a cap of 5 s, half the 10 s hook
timeout, so the decision is still written in time. A load that cannot be read, or is not a number, gives the 3 s floor
(a load that is infinite gives the cap). The budget never exceeds what is left of the hook's own: the check's deadline is the lesser of the load-aware value and
the guard's pre-decision deadline, and when none is left the command is denied at once, unchecked, as `input-shell`
(fail closed). Nothing else changes: a check that still runs out is denied as above and logged
as `input-shell` with its duration. The tradeoff: the check itself is slowed by a busy machine, and a fixed budget turned
that load into denials of clean commands. A longer budget costs at most the cap in added wait on a command that is slow
to check, and it never lets a command through that was not checked. Nothing here is a new measurement; the floor and the
cap are chosen limits (`SHELL_CHECK_FLOOR_SECONDS`, `SHELL_CHECK_CAP_SECONDS` in `safo.modes.hooks`), not measured values.

Not covered, by design: names built from variables (`a=generative; b=language; curl https://$a$b...` with no
`doppler`), names decoded (`base64 -d | xargs curl`) or read from a file or the environment, a script or program the
command merely runs, a shadowed Python module defined outside the command (a file named like an installed module on the
import path), an alias or function defined by a shell startup file the guard never sees, and anything the folding and regexes do not name. The wrapper holds the real gates.

That is the whole claim. Not covered: a wrapper script or alias under another name that hides `safo`, a command written
to a file and run later, other shells than bash, and any language that calls `safo` or the API from inside a program. It does not promise to read every way a shell can build a command: a form outside the list above
is not seen. A line over 4000 characters that mentions any of these, more than 50 commands, or a check that runs past the
guard's deadline is blocked, and so is a private-terms file that does not load or a terms search that does not finish
(see [Gemini](gemini.md)). Every block names the line, the reason and the fix. A false positive is a block, not a leak;
the test suite runs the guard over the repository's own docs and sets a ceiling on false positives. It is a speed bump
against an honest or prompt-injected model writing a brief, not a sandbox, and raw SDK use outside a brief or a shell command is out of its
reach. The guard is not the gate that holds: the free-tier limits are enforced again by the wrapper itself, and a request for money
is refused before any request is made; the only such path is the broker, which verifies a fresh signature per call. When the dispatch event cannot be
read (over 1 MiB, not valid JSON, cut short, or timed out), or `agents.yaml` cannot be loaded, these two rules still
run or are applied as a literal check (see Failing safe).

## Failing safe

A hook sits inside someone's session, so every error lets the work through, visibly.

- Malformed, oversized (over 1 MiB), non-object or missing-field input, a standard input that never arrives (5 s), an
  unreadable or invalid `agents.yaml`, a corrupt mode file, a failed state or log write, an unexpected exception and a
  command line the hook cannot parse (see the next bullet) all exit 0, print the fixed line `SAFO routing guard degraded: enforcement may be
  incomplete; inspect safo hooks status.` as hook JSON, and add an enum-only record to the log. No exception text, input
  value or prompt is echoed or stored.
- **The Gemini rules do not fail open.** They need nothing from `agents.yaml`, so when it cannot be loaded the brief is
  still checked by `gemini-paid` and `gemini-material`, and a violation is denied (the degraded notice stays in the same
  answer). When the event itself cannot be used, the decision is never made from a prefix. An event over 1 MiB is read
  to its end, up to 8 MiB and 4 seconds, and the whole stream is checked for Gemini markers as it goes (the end of each
  chunk is carried into the next, so a marker cannot hide at a boundary): the words `safo` and `gemini` both seen, the
  vendor host, an SDK name, the config name of the second key, or a decode-to-shell form, after the same normalization the brief scan
  uses (fullwidth and look-alike letters folded, invisible characters removed, quotes and backslashes removed, JSON
  escapes such as `\n` and `\uXXXX` decoded). The event scan also denies what the brief scan's flow rule blocks, without
  lines (more than 2000 assigned names, the brief scan's own cap, or more than 50000 referenced names is itself a marker, never a
  silent stop; a risk token together with any expansion anywhere in the stream is one too, as is a brace expansion inside a word that holds `--`, `appro`, `cap` or the word for billing): an ANSI-C word with an escape, `printf -v` with escapes, or a name assigned anywhere and referenced anywhere while
  `safo`, `gemini` or escape-built words are named. A marker anywhere is **denied** with the diagnostic kept. An event longer
  than 8 MiB, or one that does not finish arriving or cannot be checked within the time, is **denied** as too large or
  incomplete to check. Only an oversized event whose whole stream was read and checked and held no marker is the degraded
  allow. Malformed JSON within the cap is checked whole the same way. A standard input that stalls after some bytes is
  checked for markers and denied either way; one that never delivers a single byte is the degraded allow. No other rule
  changes.
- What a failure switches off: input or configuration failures switch off every rule except those two; a state failure (missing, invalid,
  future-dated or other-session state, or a re-probe that failed) switches off only the local-step rule; a mode failure
  falls back to `warn`.
- Editing `agents.yaml` mid-session changes the name of the session's probe file (it hashes the merged configuration), so
  the saved probe no longer applies. The first dispatch after the edit probes again at once, without the one-a-minute
  limit and with up to 3 s per request (a stale state's re-probe uses 1.5 s), and the guard adds one line saying
  the local LLM was probed now. That is not a degraded state. If the re-probe finds the
  endpoint unreachable, the dispatch is degraded and the notice's diagnostic is `reprobe-timeout`, so an outage is
  told apart from an edit; later dispatches retry at the usual one-a-minute rate. The log keeps its fixed diagnostic
  list, so that record says `probe`. SAFO does not carry the session's repository binding (`tracking_exempt_repos`) to
  the new file name, so after an edit the exemption does not apply until the next `startup`; this is bookkeeping, not
  protection (see the same-user limit below).
- A hook command line never reaches argparse's writing paths. argparse prints usage and the error to standard error
  synchronously before it exits 2, and a full stderr pipe would block that until the host killed the hook (fail-open,
  SAFO #130); exit 2 is also what a host reads as a BLOCK. So the real entry (the module form and the console script)
  recognizes `hooks guard` before argparse is even built and parses its arguments by hand: exactly what `safo hooks
  install` writes, `--agents PATH` and `--agents-local PATH`, each at most once, in either order. Those go straight into
  the guard. Any other guard command line (an unknown flag, a missing value, a repeated flag, `--help`, a stale or hand
  edited install) is a configuration error and not a policy decision: nothing is written to standard error, argparse's
  exit 2 is never used, and the hook answers with the same visible degraded allow as every other failure, through the
  bounded write: exit 0 if the line was delivered, 1 if not. The same holds for `hooks probe`: in the real entry,
  when standard input is not a terminal, the hook parsers print nothing (usage, error and help are suppressed) and the
  failed parse becomes the degraded line. A person at a terminal still gets argparse's usage and help, and `hooks status`
  (a command a person types) keeps argparse's messages.
- The guard has one clock, and it starts when the PROCESS started, not when the guard's code first runs. `safo` records
  the process start the moment it is imported: on Linux from `/proc` (the process age is `/proc/uptime` minus the start
  time in `/proc/self/stat`; both count from boot, so the difference is exact, and reading them cannot block); anywhere
  else, or if the age looks wrong (negative, or over a minute: a long-lived process, or clocks that disagree), it is
  the time of the import, the earliest point left; the fallback is exercised by a test and documented here. The age is
  a difference of two boot-time values, so a suspend does not distort it. The real entry
  (the module form and the console script, through the `run` function of the cli module) arms the guard with it; a test calling `main()` in a
  long-lived process does not, so its budget starts when the guard does. Interpreter start-up, package imports, the
  parser and argument parsing are therefore INSIDE the budget. With the host timeout T (20 s in the installed
  settings since #1084, which the guard learns from `SAFO_GUARD_TIMEOUT` and assumes to be 10 s when it is not set; scaled in tests) the points are all measured from the process start:
  - the decision is written by `decide_by = T - m`, where the margin `m = max(2 s, 0.1 T)`, clamped to 40% of T for a
    very small scaled budget: 8 s for T = 10, 18 s for T = 20, 3 s for T = 5;
  - lookups, the re-probe and every other pre-decision wait stop one reserve earlier, at `decide_by - min(1 s, 0.1 T)`
    (7 s for T = 10), so there is time to compute and write the line;
  - the post-delivery work (the log and the markers) is waited for until `T - 1 s`, plus 0.5 s, still before T (9.5 s).
  The decision write itself is given until `decide_by`, with NO minimum: a full pipe whose reader never drains it ends
  the process with exit 2 at about 8 s, 2 s before the host would kill it. If `decide_by` has already passed when the
  line is about to be written (a late start), nothing is waited for and nothing is written: a denial exits 2, anything
  else is a silent exit 0. No wait of the guard, pre-decision or after the line, ends later than `T - 0.25 s` from the
  process start. A process whose start-up alone reaches the host's timeout cannot be made safe from inside the Python
  entry; the boundary there is the host (`onFailure: block`) or an external launcher, as SAFO #130 tracks. The rule from SAFO #130 stands: a
  hook the host kills at T is fail-open and its output is discarded, so everything above exists to be out before T. A
  test runs the guard under a watchdog that SIGKILLs its process group at the scaled T and checks that the line and exit
  code came first, for a full stdout pipe, an invalid `SAFO_APPEND_LOCK_TIMEOUT` with a full stderr pipe, and a cold
  start that sleeps before `safo` is imported (Linux; elsewhere the start-up before the import is not counted).
  Importing any module on the guard's path performs no I/O at all (no write to stdout or stderr, no warning): the
  lock-timeout warning is kept in the `LOCK_TIMEOUT_WARNING` variable of the guardlog module and printed by the cli module's `main()` only for commands that are
  not hooks, after they ran. The decision is computed and then written
  and flushed to standard output FIRST, on both the Agent and the Bash path (one shared function); only then is the
  log appended, best effort. A re-probe gets at most what leaves two requests per endpoint and 2 s for the issue
  lookup, and is cut off in total at twice that per-request time (a socket timeout is per read, so a server that sends a
  byte at a time would otherwise hold it); an endpoint still silent then counts as unreachable. If less than 0.5 s per
  request is left, the re-probe is skipped (nothing is claimed, so a later dispatch may try) and the notice names
  `reprobe-skipped`. The event read on standard input also stops at the clock (the lesser of 5 s and what is left).
- Loading `agents.yaml` runs under a wall-clock bound: a daemon worker thread is joined for the time left until the
  guard's deadline (at least 0.25 s) and LEFT RUNNING if it is still going (the process ends right after the decision). A thread works the same on Linux and macOS and
  in any thread; a signal timer would not. On expiry there is no configuration, so every rule is off, as for an
  unreadable `agents.yaml`: a visible degraded allow (log diagnostic `timeout`) with the notice `budget exceeded:
  configuration load timed out, rules disabled`. That is fail-open and is stated as such. The realistic trigger is a
  wedged filesystem or kernel read, which cannot be made without privilege. It is NOT an ordinary FIFO: the production
  reader opens with `O_NONBLOCK` and refuses a non-regular file, so a planted FIFO is rejected at once as a `config`
  failure and never reaches the timeout (a test runs the real loader on a FIFO and pins that). The timeout path itself
  is tested with a synthetic loader that never returns, and says so. What stays unbounded: the read keeps blocking until the process ends
  (it only reads), a state-file read or `fsync` that blocks is not interrupted, and a host that kills the hook before
  the line is out prints nothing. If the load finishes but the clock is past its deadline, the re-probe and the issue
  lookup are skipped and the notice says `budget exceeded: lookups skipped`; a brief whose issue could not be verified
  then follows the usual rules (denied in block mode, flagged in warn mode).
- Delivery is an explicit step: every character of the line is written (a text stream's `write()` returns how many it
  took; a short count is written again from where it stopped, and no progress, or a return that is not a count, is a
  failure), then it is flushed. If that fails (a closed or broken pipe) nothing else is done: no log append, no second
  line, no diagnostic, because once any byte of a decision was attempted nothing else is ever written to standard
  output. For an undelivered denial, the guard attempts a fixed warning on standard error; errors there cannot prevent blocking. The one exception is the start-up warning for an invalid `SAFO_APPEND_LOCK_TIMEOUT`, an operator
  misconfiguration, written once at import. The tests that run the guard as a real process use `posix_spawn` (POSIX
  only); none of them needs `/proc`. The exit code says what was lost: a denial that could not be delivered exits 2, which Claude Code reads as "block this call" (so it
  never fails open); an undelivered non-denial exits 0 for a known non-agent tool and 1 otherwise, both non-blocking. This is the one case where the guard
  exits 2. That the host treats exit 2 as a block and exit 1 as non-blocking is the host's documented hook contract,
  not verified by a test here. A failure in the diagnostic path is caught and becomes the same exit code.
- The invariant, true by construction because the guard is a short-lived PROCESS: a thread cannot be canceled, so
  nothing relies on canceling one. Bounded work runs in daemon threads that the main thread waits for with a deadline.
  When one overruns, the main thread goes on without it, delivers the decision, and the process then ENDS through
  `os._exit` (the guard's only exit point, taken even when everything finished normally): every thread stops at
  once, runs no clean-up, and a blocked call can never resume. In detail:
  - The decision is written and flushed by a thread that the main thread waits for until `decide_by` (see the clock
    above). A reader that keeps a full pipe open and never drains it
    cannot hold the decision back: at the deadline the line counts as undelivered and the process ends with exit 2
    for a denial (the host then relies on exit 2), 0 for a known non-agent tool, or 1 otherwise. Flags on the shared file description are never
    changed. A write that returns a short count is written again until complete; no progress is a failure.
  - If a PRE-decision worker overran (config load, state and mode reads, the re-probe), the verdict is computed from
    what is available, the line goes out, and the process ends at once: no audit or decision write is attempted in
    that dispatch (it is not logged; the line carries the slow-state notice). A pre-decision worker that was left
    running can write only probe and health caches while the main thread computes and writes the line: the re-probe's
    lock file, its `.attempt` marker and the saved probe state. Those are hints that can change the NEXT dispatch's
    notice or health, never a verdict. That short span, from the overrun to the exit, is the only time a left-behind
    thread can act.
  - Otherwise, after the line is out, the audit and decision writes run in one worker that the main thread waits for
    until the same deadline: the `.repo` modification time (a hint), the claim of the probe notice, the log append,
    the clear of the log-failed marker whose notice was in the line after a successful append, and the recording of a
    failed append. If it is not
    done by the deadline the process ends. What a deadline-driven exit can still allow: a system call already
    entered at the moment of the exit may complete; nothing is started after it. A wedged append therefore leaves no
    log-failed marker, and the next dispatch cannot report it.
  - Inventory of writes. BEFORE the decision: only the re-probe's (the lock file and its directory, the `.attempt`
    marker, the probe-state lock and replace, and its clean-up unlink), each in a pre-decision worker. AFTER the
    delivered line, in the post-delivery worker: the `.repo` utime, the marker clear or junk removal (rename to a side
    name, delete, put back), the side-object pruning, the notice claim, the log lock, the append and any quarantine of
    a corrupt log, and the log-failed temp file, install and blocker removal. Everything after the line is bounded by
    the process exit.
  - The tests run the guard as a real process with each of those steps blocked behind a barrier file, check the process
    ended with the right exit code and the line was out in time, then release the barrier and compare a snapshot of
    every path, mode, modification time, size and inode under the state folder: nothing changes.
- The verdict never depends on state writes. Everything that touches the state folder before the verdict (the saved
  probe state, the re-probe's lock and `.attempt` marker, the probe, the save of the probe state, and the pure read of
  the bound repository) runs under a bound, in a daemon worker thread
  that is left running if it does not finish (the process ends right after the decision): a read batch gets at most 1.0 s (at least 0.25 s, and not past the hard
  limit), and the re-probe gets its own total (twice the per-request time plus its slack) plus 1.0 s for its file work,
  never past the deadline. If any of it does not finish, probe health is `unknown` (the local-step rule is off, as for
  any unknown state), the repository counts as NOT BOUND (the existing fallback: no `tracking_exempt_repos` or
  `lead_wait` exemption, so a brief without an open issue, or a wait, is judged by the rule), no further state work
  is done in that dispatch, and the verdict is computed from the configuration alone. The line carries the fixed
  notice `state folder slow: probe state skipped`.
- The mode file read is bounded the same way (at most 1.0 s, at least 0.25 s, not past the hard limit). The documented
  fallback for an unreadable mode file is `warn`, which would let a violation of an explicit rule through as a warning,
  so on a TIMEOUT the verdict is computed in `block` mode: fail closed on a slow mode file. The line says `state folder
  slow: mode file skipped`. (A mode file that is merely unreadable or invalid still falls back to `warn` with the
  `mode` notice, as before.) `lead_wait.mode` set explicitly to `warn` in `agents.yaml` stays what it says.
- Between a computed decision and its emit, the only other state-folder work is a READ-ONLY check of the first-notice
  flag (when the probe is not healthy) and a READ-ONLY inspection of the log-failed marker, under the same bound (at most
  1.0 s, at least 0.25 s, not past the hard limit). The worker changes nothing. The flag is claimed, and any junk at the
  marker name removed, by the post-delivery worker (see the invariant above) only after the line that carries that notice was delivered; an undelivered
  line, or a process killed between the emit and the claim, leaves both as they were, so the notice or the marker
  comes back on the next dispatch. If the check does not finish it is skipped: the decision goes out WITHOUT those
  notices, with the fixed text `notices skipped: state folder slow`, and the flag and the marker are left as they
  were (the check is read-only, so a worker that finishes later creates nothing and leaves no descriptor open). The once-per-session
  probe notice appears only while it is unclaimed: another notice in the same line does not bring it back.
- A computed denial is recorded when the verdict is computed, so an unexpected failure anywhere between the verdict and
  the emit exits 2 (block) instead of falling through to a generic diagnostic and exit 0.
- Because the decision is printed before the log is touched, a failed or skipped log write can no longer appear in the
  same JSON line. Persistence is best effort and catches any exception (not only I/O errors). It is reported by a small
  marker file (`log-failed` in the state folder) that the NEXT guard run reads and reports as
  `previous log write failed` in its own line (log diagnostic `log-write`), with the error class, errno name and
  log directory when available. The home directory is abbreviated; exception messages and log contents are not saved.
  The marker remains until a later append succeeds and its notice has been delivered. The marker is opened relative to a
  descriptor of the state folder (checked on the descriptor: ours, not writable by others), never blocks, never follows
  a link, and must be a regular file of ours. The first install of a failure is an atomic rename of a fresh file (new
  inode, new token) over the marker, so every failure has its own identity. A run records the identity it read (device,
  inode, mode, modification time in ns, size) and removes the marker only if it still has that identity, so a failure
  written by another run in between is kept and reported next. If the rename fails because a directory is in the way,
  only that observed blocker is removed; only if the removal really happened is the install retried, and then with a
  hard link, which never overwrites. There is NO rename fallback: where the filesystem has no hard links (EPERM,
  EOPNOTSUPP, ENOTSUP, EXDEV, ENOSYS) or the name is taken (EEXIST) the retry installs nothing, this run's temp file is
  dropped, and the failure is not recorded until the blocker is gone by hand (the decision is unaffected); a rename
  would overwrite a newer marker, and a look at the name before it is a race. If the blocker was replaced meanwhile, the newer marker is left alone, this run's
  temp file is dropped, and the failure counts as recorded because a marker exists. Junk at the name (directory, FIFO,
  link, foreign or loose-mode file) is removed after the line is delivered, by one look, an atomic rename to a unique
  side name, and a second look at the MOVED object: only an object that still has the observed identity is deleted
  (rmdir or unlink chosen from that same look). The answer is True only if the object is really gone: a directory that
  is not empty stays under its side name and the answer is False. At most 8 side objects (hidden entries named after the marker, with a random suffix) are
  kept: empty directories and our own regular files among them are pruned first, and at the cap nothing more is moved
  aside, so repeated planting cannot grow the folder without bound. Anything else that was moved is put back without
  overwriting (a hard link) and, if it cannot be put back (the name is taken, or there are no hard links), it is KEPT
  under its side name, never deleted. Side objects are pruned only when they are older than five minutes (by ctime,
  which a rename updates, so one a live run has just moved aside is never old) and are named exactly as the guard names
  them (pid and a random id), and then only an empty directory or a regular file that is ours; links, FIFOs, other
  names and directories with content are never pruned (they still count toward the cap). The junk is reported once as
  `log-failed marker unusable` (in that line). Remaining windows,
  all inside the same-user residual (#61): between the first look and the rename a replacement is briefly moved aside,
  so a concurrent reader can miss a marker for a moment; the five-field identity tuple is best effort (a recycled inode, or a
  filesystem with coarse timestamps, could repeat it); and a failure landing between a marker's identity check and its removal by a clear can still be lost. A
  line carries every applicable notice, highest priority first (`mode` or `mode file skipped`, `state folder slow`, `notices skipped`, the
  marker's notice, `budget exceeded`, the probe notice), and the marker is deleted only after a line that shows its
  notice was delivered. The marker is same-user writable like the rest of the state: it can only add a notice and
  never grants anything.
- The limit of what writing the decision first covers (vendor documentation for Claude Code hooks, fetched through a
  summarizing tool, so taken from an extraction, not read in full): a PreToolUse command hook that reaches its timeout
  does NOT block the call, and its output is discarded, unless the hook entry sets `onFailure: "block"`. So the
  decision first only helps when the line is out before the host's timeout; a hook that is killed at the timeout is
  fail-open. Whether the settings that `safo hooks install` writes should set `onFailure: "block"` is tracked separately
  (SAFO #130) and is a settings decision for the maintainer; this document does not change it. Anything this page says
  about what the host does after a flushed decision and a later kill is therefore subject to that rule.
- A log that is not valid UTF-8 anywhere (a complete line or the incomplete tail) is corruption. `append_log` moves it to
  the log's file name plus `.corrupt-<UTC timestamp>-<pid>` (mode 0600, same folder, same trusted-directory rules) and starts a fresh
  log. It never touches `log.jsonl.1`, the real archive. At most 5 such files are kept; the oldest names are deleted
  beyond that, so repeated corruption cannot fill the disk. It does not raise. The same-user residual (#61) still holds
  here: an actor running as the same user can damage, replace or delete the log and these files; the log is advisory
  telemetry, not tamper-evident evidence.
- A re-probe that times out stores an unreachable state for `max_state_age_seconds` (300 s by default), so later
  dispatches log health `healthy` and `local_reachable` false and repeat the owner notice.
- The line shown after the first probe under a new configuration says there was no saved probe for it (an edit, or a
  session with no probe yet; SAFO cannot tell which) and that no `tracking_exempt_repos` binding carries over.
- `safo hooks probe` run by hand on a terminal waits a quarter of a second for an event; if none arrives it prints a
  usage line and exits 0, with no log entry. An event that does arrive (a wrapper that gives the hook a pty) is
  processed as usual, and so is a piped payload.
- Same-user limit, tracked in #61 (Guard the guard). The probe state, the `.repo` binding, the `.attempt` marker and the
  log are files under the same user id as the model the guard governs. An actor that can write the state directory can
  forge a fresh `{reachable: false}` state (which switches the local-step rule off), forge a `<probe>.repo` file (which
  grants a repository exemption: a test pins this), pre-create `.attempt` (which suppresses a re-probe for a minute),
  delete the state and `.attempt` before each dispatch (which forces the slow re-probe every time), or append a valid
  record to the log (which can make `safo hooks status` read healthy). The log is advisory telemetry, not evidence.
  SAFO does not try to stop this here, and none of the above is a security boundary; the guard stays a speed bump
  against accidents.
- A denial that was computed survives a log failure.
- stdout is exactly one JSON line or nothing. `probe` and `guard` never exit 2 (a host reads that as a denial), even for a bad flag. The one exception: a guard denial whose line could not be delivered exits 2 so the host blocks (see Failing safe).
- The host's own timeout (15 s for the probe, 20 s for the guard in the installed settings; the guard assumes 10 s until `SAFO_GUARD_TIMEOUT` says otherwise) is the last backstop. How a
  given Claude Code version treats a timed-out or crashed hook is not verified here.

## What is stored

Under `$XDG_STATE_HOME/safo/hooks` (default `~/.local/state/safo/hooks`), mode 0600: `log.jsonl` (decision, mode, model
identifier or `unknown`, booleans, rule names, health, diagnostic enum; at most 2048 bytes a record, 4 MiB, one archive)
and per-session probe files named by a hash of the session id and the merged configuration, holding a completion time,
booleans and role flags. A shell command denied by the model-service rules (#364) is logged as `decision: deny`,
`diagnostic: gemini-deny`, `health: healthy`; `safo hooks status` counts those as `model-service denials` and the real
unparseable-input errors as `input parse failures`, on separate lines. A log row with `gemini-deny` is not valid to a
safo from before this change, which skips it and reports the log as degraded.

The old `input` diagnostic covered three different failures (#615), so it is split; each is a degraded `error` row:

| Diagnostic | Cause | `safo hooks status` line |
| --- | --- | --- |
| `input-parse` | the hook's event (or a probe's) could not be parsed, or was invalid | `input parse failures` |
| `input-args` | the hook's own command line could not be parsed | `input parse failures` |
| `input-oversize` | the event (the guard's or the probe's) was over the size cap (1 MiB), or too large or slow to check whole | `oversized events` |
| `input-shell` | the shell vendor check (#209) did not finish inside its time budget, so the command was denied (fail closed) | `shell checks not finished`, with the longest duration |

Rows written before the split carry `input` and are still read; status counts them as `input parse failures`. An
`input-shell` row also carries `check_ms`, the whole milliseconds the check ran (an integer from 0 to 600000); no other
row has that key, and a row that has it with any other diagnostic, or with `health: healthy`, is not valid. The visible warning names the cause too (fixed text, no command or input value): `input-shell` says a
shell command could not be checked in time and was denied, `input-oversize` says the event was too large to check, and a
failure of the SessionStart probe is its own notice, `SAFO routing guard degraded: the session probe could not finish (cause)`, which says the
local-model status is unknown and that nothing was denied, so it never reads like a guard denial. Every other code keeps
the generic degraded line. A safo from before #615 does not know the new codes or the key: it skips such a row and reports the
log as degraded, the same as for `gemini-deny`. No prompt, description, address, endpoint name or loaded-model name is stored. Probe files
untouched for a week are removed when a session starts. The mode lives in `~/.config/safo/mode`.

SAFO creates its own state and config directories mode `0700`. Existing directories must belong to the
effective user. Group write requires a verified [user-private group](worktree.md). If trust checks fail, the
guard allows with the degraded notice and writes no log, lock or state there, the probe reports a state-write
failure, and an untrusted config directory means the mode file is ignored (`warn`, health degraded). The reason is
that a lock is a pathname's inode: anyone who can write the directory can unlink a held lock and make a second one, or
replace the mode, state and log files.

## Installing safely

For [Antigravity CLI](antigravity-hooks.md), check the generated registration and run
[the installed-hook self-test](hooks-e2e.md). Start in `warn` and read `safo hooks status`.
Before switching to `block`, verify in a disposable session that the client displays warnings and honors denials.

## Where the local files may live

Under GitHub Actions the agents file, the local override and the outcomes log are refused when they lie inside
`$GITHUB_WORKSPACE`, by the path as written or after following links, and every explicit path is refused when
`GITHUB_WORKSPACE` is unset; only the home defaults remain. Accepted residual: outside Actions, an explicit `--agents`,
`--log` or `$SAFO_AGENTS` naming a file in the current directory is the user's own deliberate choice and is allowed
(the current directory is never searched on its own).

## Endpoint destinations

An Ollama endpoint may be loopback or a private LAN address. Link-local, unspecified, multicast and cloud-metadata
addresses (including IPv4-mapped IPv6 and decimal, octal and hex spellings) are refused when `agents.yaml` is loaded
and again at connect time. A name is resolved once, every address it returns is checked, and the connection goes to the
checked address with the original `Host` header, so a DNS answer that changes between the check and the connection has
no effect.

## Log append wait

`SAFO_APPEND_LOCK_TIMEOUT` is how many seconds a log append waits for another writer's lock. Default `3.0`; the value
is read once when `safo` starts. A value that is not a number, not finite (`nan`, `inf`, `1e999`) or not above 0 is
ignored: the default is used and one line naming the variable is printed to stderr after the command has run, for every command that is not a hook (a
hook never prints it, and nothing is written when `safo` is imported). A value above
the maximum of `5` is clamped to 5. A bad value never stops `safo` from starting.

The value is read with Python's `float` syntax, so `1_0`, non-ASCII digits and tiny values such as `1e-5` count as
numbers; anything above 5 (including the underscore forms) is clamped.

Budget: the host gives the guard 20 s (10 s for an entry installed before #1084, see docs/exemptions.md), and the guard runs on one clock from the start of the process (see Failing safe
for the arithmetic: the decision is out by 8 s). The decision is written and flushed first. The append then waits for the lock for the setting or for what is left until 9 s,
whichever is less. If less than 0.05 s is left, or the clock is already past 9 s, the append is skipped: it is never
started late and never stretched past 9 s. A longer setting therefore does not extend the hook. A skipped or failed
append is reported, on the next guard run, as `previous log write failed` (see Failing safe). The
configuration load and the notice I/O are bounded in wall time (see Failing safe). A hook killed at the host's
timeout is fail-open and its output is discarded unless the hook entry sets `onFailure: "block"` (SAFO #130). The append itself is not interruptible once it holds the lock (fsync can block). The
other lock users (mode, probe state) keep their 0.5 s wait.

## Known limits

- The lead-never-waits rule is a tokenizer, not a shell parser. It is a speed bump against accidents, not a sandbox:
  an actor who can already run arbitrary Bash as the same user can also edit the guard's config, mode file and logs.
  These cannot be decided from the text of one call. Each is allowed, and each has a test that asserts exactly that, so
  the docs and the code cannot drift:
  - [limit: variable-built command] `cmd='sleep 60'; $cmd`.
  - [limit: variable passed to a shell] `c='sleep 60'; bash -c "$c"`: the string is a variable, not text.
  - [limit: encoded payload piped to a shell] `echo c2xlZXAgNjA= | base64 -d | sh`.
  - [limit: interpreter] `python3 -c` or `perl -e` with a sleep call inside, and any other language's sleep or poll.
  - [limit: script file] `bash poll.sh`: the file is not read, so a loop in it is not seen.
  - [limit: alias] `alias w='sleep 60'; w`: an alias defined earlier or in a startup file.
  - [limit: remote command] `ssh host 'sleep 60'`: the wait runs elsewhere (and still holds the thread).
  - [limit: variable behind eval] `x="sleep 60"; eval "$x"` with no function defined in the call.
  - [limit: variable behind command] `x=sleep; command $x 60`: the word after a wrapper is a variable.
  - [limit: variable behind exec] `x=sleep; exec $x 60`.
  (When the same call also defines a function, a variable-expanded command word is `unscannable-indirect` instead.)
  Also not seen: `timeout ... tail -f`, a function defined in an earlier call, and a wait inside a function body that
  is not a brace group. Shell grammar is approximated: `case` arms are read as plain commands, and `${...}` is read for
  its substitutions only. `parallel` options are a fixed list, and an option outside it is `unscannable-indirect`. Executable syntax nested deeper than 3 levels, a brace-built command, an
  indirect call next to a function definition and a scan that runs out of time are reported as `unscannable-*`
  rather than guessed at. The cheap pre-check tokenizes any call that contains a quote, backslash, `$`, backtick or
  `{` (or the word `parallel`), so a word built from pieces (`sl''eep 60`, `sl{e,e}p`) is not missed; a call with none of those and
  none of `sleep`, `watch`, `checks` reads no configuration and logs nothing. It would rather miss the cases above
  than flag text. Whether a given Claude Code version puts `agent_id` on sub-agent events was not verified in a live
  SAFO session; if it did not, a sub-agent's watch would be flagged as the lead's (a warning in `warn` mode, a denial in
  `block`). Test that in a disposable session before `block`.

- The approval token is forgeable (see rule 2). Signed key approvals provide a separate single-use option; they are not
  bound to a session; they bind the exact brief digest. See [key approval setup](key-approval-apply.md).
  Hardware-key approval is the signed replacement; see [key approval](key-approval.md). The optional root-owned policy enforces a key approval floor and additional gated models.
  The token roadmap includes future work on stronger protections.
- Directory checks look at the SAFO directory itself, not the path above it, and the installer's own lock and temp file
  sit beside the settings file you name (for example `/tmp`), which it does not require to be private.
- The installer narrows the replace race but pathname operations cannot close it: an external writer can still land
  between the final identity check and the rename.

The installer merges three entries: the session probe, the Agent/Task/Bash guard, and the Bash merge hint.

The advisory merge hint points Bash `gh pr merge` calls to `safo-ship` and `safo-threads`; it never denies.
`safo hooks status` reports `merge hint: installed` or `merge hint: absent`.

Model approvals use either the existing token or a signed, single-use key approval. `hooks.approval_method` is `token` by default; set it to `key` to require a challenge and disable token exceptions. The decision log records the method and, for a key approval, its signer label. Verification or storage failures reject gated key approvals.

A key approval binds the model, exact brief digest, creation and expiry times, a nonce and a digest of the reason. It expires after at most
15 minutes and is consumed once. The verified signed text must be canonical. A missing key or verifier failure refuses
key approval for gated models; ungated work is unaffected. The token remains available when enabled.

The optional root-owned approval policy sets a key floor and can require approval for additional models. Invalid policy blocks gated dispatches. Status reports the effective method, floor, enrolled key count and blocked downgrade; decision records also flag a weaker method while keys are enrolled.

The older dispatch guard can waive its model approval marker only when `safo hooks key-gate-active` exits successfully within two seconds and its stripped standard output equals `key-gate-active: yes`. The SAFO guard already denies a gated model without a valid signed approval for the exact brief digest; adding a marker after signing changes that digest. A missing command, timeout or failed probe keeps the marker requirement. This probe never reads or consumes approvals. The command is routed as a hooks subcommand by the CLI.
