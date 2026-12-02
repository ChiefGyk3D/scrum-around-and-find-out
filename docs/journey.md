# A journey from issue to merge

This is a worked example of a documentation change. The names and numbers are placeholders; the results shown are illustrative, not a claim that a live issue or pull request was processed. Commands and failure names below are checked against the repository implementation and linked reference pages. Live GitHub behavior for this example is unverified.

## 1. Put the work on the board

Create an epic first if no existing epic fits, then create the task issue and record its number. The issue describes the intended change and acceptance checks. The epic groups related work so a card has context beyond its title. For example, after creating issue 123 under epic 100, make a file `cards.json`:

```json
{"cards":[{"repo":"owner/repo","issue":123,"kind":"Task","epic":"Epic 100","effort":"M"}]}
```

```sh
safo-cards plan cards.json --board board.yaml
safo-cards apply cards.json --board board.yaml
safo --board board.yaml audit
```

`plan` reads the board and shows changes without writing. `apply` adds a missing card, sets its fields and reads them back. The values must match the configured board options and repository list. An invalid table refuses the whole batch before calls; a failed read, write or read-back stops with a nonzero exit. A lost write reply has an unknown outcome and is not replayed automatically. `audit` reports drift: exit 0 is clean, 1 is drift, 2 means it cannot tell. Fix drift before dispatch. The card's Kind, Epic and Effort make work visible and sortable; the guard's issue lookup alone does not prove the card or epic is present. See [Cards](cards.md) and [No hidden work](no-hidden-work.md).

## 2. Route and measure pace

```sh
safo route technical-docs
safo-pace --no-state
```

`safo route` recommends from the configured task shape and available headroom; the author and reviewer are separate. `safo-pace` reads a local usage cache and computes usage divided by elapsed week. An illustrative result is `mode=lean pace=1.04x used=52 elapsed=50.1 age=120`. Pace prevents a short burst from exhausting the week's allowance. A stale or untrusted cache can produce `mode=unknown` with a reason, not a guessed reading; the command exits 0 even on reader failure. The route table treats unknown like lean. Security work stays on the cyber tier regardless of pace. See [Routing](routing.md), [Pace](pace.md), and [Pace route](pace-route.md).

## 3. Dispatch with a traceable brief

A dispatch is an agent tool call, not a shell command. Its brief includes these lines outside a code fence, plus scope, acceptance checks and cleanup duty:

```text
issue: owner/repo#123
task-class: implementer
class: implementer-specified
local-llm: n/a - implementation work
```

The main `safo-guard` hook checks the model, local step or reason, and the issue. It checks that the issue is open through GitHub, with a short cache. In block mode `no-issue`, `issue-unusable`, or `issue-unverified` can deny the dispatch; warn mode reports instead. A failed lookup is not evidence that an issue is open. The separate `safo-pace-guard` only warns for an `implementer` in lean mode, suggesting Codex; it never denies. The main guard's pace-route check uses the separate `class:` marker and can deny in block mode. These are distinct checks, not interchangeable labels. The hook is a speed bump, not a security boundary. See [Hooks](hooks.md) and [Pace guard](pace-guard.md).

## 4. Produce the change

For a specified implementer task routed to Codex, put the complete brief in `prompt.txt` and run:

```sh
safo-codex-run --class implementer --prompt-file prompt.txt --worktree /path/to/worktree
```

The wrapper checks ownership, repository configuration and a clean worktree before starting. It refuses unsafe configuration or a dirty implementer tree with exit 2, rather than allowing repository-controlled Git settings to run unchecked. Exit 60 means the result was missing or incomplete; exit 0 still requires reading the result and checking the work. See [Codex run](codex-run.md) for the residual configuration race and other exits.

For a suitable text-only task, use the local route described in [Local LLM](local-llm.md). Its output is a draft to check against sources, not a verdict. If the local service is not seen, tell the owner before troubleshooting or using a workaround; exit 75 means the queue is busy and can be retried. The local wrapper is external to this repository, so its live behavior here is unverified.

## 5. Review and fix

A fresh reviewer checks specification compliance and quality separately. Fix blocking findings and request a scoped re-review. The documented loop caps fix rounds at five and uses a fresh implementer from round four. CI does not replace review. For security-sensitive code, an ordinary review and an adversarial review are both required. Security and adversarial work uses the approved cyber tier with the cyber program flag; no general model fallback is allowed. A filtered or incomplete review is not a pass. The runner classes `security`, `security-report`, `security-handoff`, and `security-remediation` use the cyber tier and an empty temporary folder; they take no `--worktree`, so put the material in the prompt file. Adversarial review uses the cyber-tier path described in [Codex run](codex-run.md); check the result and verdict. See [Review loop](review-loop.md) and [Routing](routing.md).

## 6. Check CI and merge the reviewed head

Open a pull request linking the issue, for example with `Closes #123`, and record its full head SHA. The checked-in watcher can observe CI before a merge:

```sh
HEAD_SHA="$(gh pr view 456 --repo owner/repo --json headRefOid --jq .headRefOid)"
safo-wait-ci owner/repo "$HEAD_SHA"
safo-ship --queue 456 --repo owner/repo --pin "456=$HEAD_SHA"
```

Confirm that the retrieved SHA is the reviewed commit before shipping. `safo-wait-ci` is read-only. `safo-ship` checks the pinned head, `CI green` and other required checks, workflow provenance, protection and review threads before merging, then reads back the result. The pin prevents a different head being silently merged. A moved head gives `HEAD-MOVED` (exit 4); failed CI gives `CI-FAILED` (1); unresolved threads give `THREADS` (3); insufficient protection gives `PROTECTED` (9); workflow changes or other protected gate inputs can require a human with `NEEDS-HUMAN` (10). A successful read-back reports `MERGED`. Do not treat a pending check or a refusal as a merge. See [Ship](ship.md) for deadlines and race limits.

For an explicitly configured development repository, `safo merge 456 --repo owner/repo --head "$HEAD_SHA"` is another head-pinned path. It refuses an unlisted or production repository with `production` (exit 10), and has its own gates and exit codes; see [safo merge](merge.md). The applicable owner and repository policy still decides who may merge.

## 7. Close the loop and clean up

Read the pull request and board state after the merge, and run `safo --board board.yaml audit` again. An audit failure is drift or an unknown state, not proof the card is complete. Remove only temporary files and worktrees created for this task after checking that no process is using them; for a disposable worktree, `git worktree remove /path/to/worktree` refuses a dirty worktree by default. Preserve work that has not been integrated. Report the observed merge, checks, board state and cleanup, or the exact blocker. This keeps the board useful as the shared record and avoids leaving resources behind.
