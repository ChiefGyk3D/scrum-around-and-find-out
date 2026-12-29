# safo merge-queue

`safo merge-queue` is a sequential multi-PR merge-queue orchestrator (Gap 26, #1304) extending `safo merge`, `safo-ship`,
`safo-threads`, and `safo-review-gate`. It checks queued PRs in order, optionally updates a behind head PR via non-force
`gh pr update-branch`, waits boundedly for `CI green` and `CLEAN` mergeability, verifies `0` unresolved review threads
and a valid Daybreak `safo-review-gate` receipt, and prints the exact head-pinned merge command for owner approval.

```
safo merge-queue --repo OWNER/NAME [PR [PR ...]] [--discover] [--limit N]
                 [--update-behind] [--wait SECONDS]
                 [--merge-dev] [--delete-branch] [--json]
```

## Never auto-merges public or production repositories

By default, `safo merge-queue` never merges any pull request. Once all five gates pass on the active head PR (skipping
any earlier PRs in the queue that are already merged), it stops and prints the exact head-pinned handoff command:

```
safo merge <PR> --repo <OWNER/REPO> --head <40-char-sha>
```

The `--merge-dev` flag is opt-in and merges sequentially (via `src/safo/leadmerge.py`, squash, `--match-head-commit`,
read-back verified, never `--admin` or `--auto`) **only** when every condition holds:

1. The repository is explicitly marked `stage: development` in the owner's fixed `~/.config/safo/agents.yaml` (unlisted
   repositories are production and refuse with exit 10).
2. `data_class` is not `public` in `agents.yaml`.
3. GitHub's live pull request API reports `private == true` on the base repository.

Any production or public repository refuses `--merge-dev` without calling `gh pr merge`.

## The five gates on each head PR

1. **Pull request state:** open, targets the default branch, same-repo head (non-fork), non-draft, non-conflicting
   (`mergeable` not false, `mergeable_state` not `dirty`).
2. **Branch freshness:** if `mergeable_state == "behind"`, refuses with exit 18 unless `--update-behind` is set. With
   `--update-behind`, calls non-force `gh pr update-branch <PR> -R <REPO>` at most once per PR and polls boundedly for
   the new 40-char head SHA before continuing.
3. **CI gate and mergeability:** waits boundedly (`--wait`, 0 to 3600 seconds, hard deadline `--wait + 60s`, 15-second
   interval) until the repo's configured gate check (default `CI green`, app-pinned when `gate_app_id` is set) concludes
   `success` on the exact 40-char head SHA and GitHub reports `mergeable == true` and `mergeable_state == "clean"`.
4. **Unresolved review threads:** calls `fetch_threads` in `src/safo/threads.py` (including outdated threads, paginated). Any
   unresolved thread refuses with exit 17.
5. **Daybreak review gate (`safo-review-gate`):** reads the head commit's tree SHA from GitHub and verifies a matching
   `S1`/`S2` receipt bound to `(head_sha, tree_hash)` in `~/.local/state/safo/review-receipts/` against
   `~/.local/state/safo/codex-runs.jsonl`, or (in read-only owner handoff mode only) verifies strictly via pinned commit
   comparison (`base_sha...head_sha`) that every added, modified, or removed file is a regular `100644` documentation
   blob in the head and base trees. `--merge-dev` auto-merge always requires a verified Daybreak receipt bound to
   `(head_sha, tree_hash)`. Any missing, tampered, or mismatched receipt refuses with exit 31 (`review-gate`).

Policy files and review receipts are read strictly from the password-database account home directory. Passing
`--agents`, `--agents-local`, `$SAFO_AGENTS`, `$SAFO_AGENTS_LOCAL`, `$SAFO_REVIEW_RECEIPTS_DIR`,
`$SAFO_CODEX_RUNS_LEDGER`, `$SAFO_REVIEW_GATE_BROKER`, or a non-account `$HOME` refuses with exit 24
(`policy-override`).

## Exit codes

Inherits every refusal exit code from [`safo merge`](merge.md) (10-30), plus:

| Exit | Reason | Meaning |
| --- | --- | --- |
| 0 | `ready` / `completed` | Head PR passed all five gates (handoff printed) or `--merge-dev` queue completed |
| 2 | usage / config | Invalid flags, bad `--repo`, missing PR list / `--discover`, or missing trusted `gh` |
| 31 | `review-gate` | Missing, mismatched, or invalid Daybreak `safo-review-gate` receipt for the head SHA |
| 32 | `public-repo` | `--merge-dev` refused because the repository is public (`data_class=public` or GitHub `private=false`) |
| 33 | `update-failed` | `gh pr update-branch` failed |
| 34 | `empty-queue` | `--discover` found zero open non-draft PRs targeting the default branch |

## CIA triad summary

- **Confidentiality:** Resolves `gh` only from trusted system directories, passes a minimal child environment, and never
  prints tokens or raw GitHub error bodies.
- **Integrity:** Enforces all five gates fail-closed on the exact 40-char head SHA, refuses policy/receipt path
  overrides, verifies `100644` blob modes for docs-only clearance, and never auto-merges public or production repos.
- **Availability:** Automates sequential behind-branch updates and bounded CI/thread/receipt re-checks across multi-PR
  `/swarm` queues without unbounded polling or force pushes.

## Port note for SHIT

Tracked in `SHIT#433`. Port as configurable settings only (repo stage, gate name, app pin, review-gate receipt path);
public and unlisted repositories default fail-closed to owner handoff.
