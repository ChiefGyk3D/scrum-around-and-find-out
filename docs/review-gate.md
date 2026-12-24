# Review gate

The Bash PreToolUse gate checks `gh pr create` against the current commit and
the diff from the merge base with the target branch. For an explicit PR base
such as `--base release` or `-B release`, the gate checks `origin/release`
first and falls back to the local branch. Pass the same `--base release` to
both commands below. Without a base flag, the gate requires `origin/HEAD` to
point to `origin/main`. Missing or indeterminate defaults block clearance.
Literal `--head` / `-H` is allowed only when it matches the checked-out local
branch (detached HEAD or mismatch denies). Literal `--repo` / `-R` is allowed
only in `owner/repo` form when every `origin` remote `url` and `pushurl`
matches `github.com/owner/repo` (missing `origin`, mismatch, or `GH_HOST`
denies). Keep local references current. The gate never fetches.

## Record and check

Commit the changes first. Include the base and head IDs, diff and test evidence
in the review prompt. Use the exact output path printed by the runner as REPORT.

```sh
safo-codex-run --class security --reviewed-commit "$(git rev-parse HEAD)" --prompt-file PROMPT
safo-review-gate record --worktree . --report REPORT
safo-review-gate check --worktree .
```

Ask the reviewer to start the report with exactly one binding line.
Replace SHA with the full 40 lowercase hexadecimal digits of the reviewed
commit. The gate also accepts `Commit` for the commit or `Reviewed-Tree`
and `Tree` for its tree. A tree can be shared by several commits. The
optional runner flag records the commit on both ledger rows. When present
it must match HEAD even for a tree binding. It never replaces the report
line. Recording and checking both verify the binding.

Use the findings table from the review protocol. An empty table has a header
and separator, optionally followed by one literal empty-table sentinel (`None`,
`None.`, `No findings.`, `No open findings.`) or one placeholder empty row
(`| No findings. | ... |`, `| None | - | ... |`) when zero finding rows were
parsed. Free-form prose before or after the table is refused so unparsed
findings cannot bypass the gate; put concise class notes on the `COVERED:`
line. Finish with these three lines, substituting the actual coverage and stop
rule.

```text
Reviewed-Commit: SHA

| id | severity | CIA | class | file:line | origin | failing input and observed behavior | disposition |
| --- | --- | --- | --- | --- | --- | --- | --- |
COVERED: F1 S1 O1 L1 P1 B1 E1 K1 T1 D1 G1 X1
NOT COVERED: none
Stop rule: S1
```

Every round must list all twelve classes on the COVERED line.
Only S1 and S2 qualify. Any uncovered scope or open Critical or High finding
blocks recording. Rows count as open unless an explicit status column says
fixed, closed or resolved. A proposed fix still counts as open. Use a regular
report file you own, at most 256 KiB, without group or other write access.

Both commands return JSON and exit 2 on refusal. Repeat the review after a
commit change. Staged or unstaged tracked code edits also block clearance.
Only Markdown and plain text paths ending in `.md` or `.txt` outside
`.github/`, `scripts/`, `src/`, `tests/` and `tools/` qualify for the
documentation exemption. Each changed file must be a regular file with
Git mode 100644 on every side where it exists. Renames check both paths.
Each Git command has a ten second deadline and a 1 MiB output limit.

## Hook integration

For Claude Code, use `safo-review-gate hook` on Bash PreToolUse. The default
command does the same thing. For Antigravity, pass the gate to the
hook adapter as a separate pre-tool guard.

```sh
safo-agy-hook --event pre-tool --silent-allow -- safo-review-gate hook
```

Keep existing guards in place. Unrelated commands produce no output. A denial
uses the hook JSON decision and exits zero. Use a literal command from the
target directory. The only allowed chain is `cd PATH && gh pr create`
with any PR options on the final command. Run staging, commits and other
commands separately, even for documentation changes. Ambiguous
targets, dynamic PR commands and malformed events can be refused.

## Trust boundary

### Stage 1 with a single user

The gate binds receipts to `safo-codex-run --class security` under the local
user trust boundary. Recording requires a successful security entry in the
runner ledger with a run ID and an output path matching the open report by
device and inode. Older entries without a path cannot qualify. Keep the
original report and ledger available. Each check looks up the run again,
reads the output, verifies its SHA-256 digest and checks the findings again.
The ledger limit is 16 MiB and each row is limited to 1 MiB.

Receipts under `~/.local/state/safo/review-receipts` include the run ID,
output path, report digest, timestamp, counts, base reference and commit,
head commit, tree and changed paths. Use mode 0700 for the directory and
0600 for each receipt. Keep the ledger directory and file free of group
and other write access. The gate checks ownership, refuses symbolic links
in both state paths and requires a single link for each ledger and receipt.

The checksum detects accidental edits. Anyone with the same UID can
replace the report, ledger and receipt and recompute the checksum. The
operator must verify that the reviewer actually received the intended diff.

### Stage 2 with a privileged broker

A trusted launcher can set `SAFO_REVIEW_GATE_BROKER=1` and pin absolute
paths in `SAFO_CODEX_RUNS_LEDGER` and `SAFO_REVIEW_RECEIPTS_DIR`. This
makes the gate a reader only. Recording is disabled. The gate requires
root ownership throughout the ledger, receipt and report paths, including
all ancestors, with no group or other write access. Use a dedicated reader
group with mode 0750 on the receipt directory and 0640 on receipts.
The gate also accepts 0700 and 0600 when readable. Restrict ledger and
report reads to the same trusted readers.

An external broker must independently verify the review, publish the
matching ledger, report and receipt, and protect the launcher, environment
and enforcement point from the submitting user. This project does not
install a broker or sign reports. Path overrides alone cannot establish
provenance if the submitter controls the hook or can disable broker mode.

The hook refuses detected pull request API writes. It cannot police
arbitrary programs, aliases, concurrent changes or requests outside
the configured clients.
