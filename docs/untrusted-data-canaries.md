# Untrusted-data canaries

Defense in depth, layer D5 (issue #662, epic #657). Code in `src/safo/canary.py`, wired into `safo-draft`.

## What it does

1. **Data block.** Text that a person or tool outside this repository wrote (a facts file, grouped CI or board lines)
   is wrapped in `<<<BEGIN UNTRUSTED DATA nonce: label ...>>>` and `<<<END UNTRUSTED DATA nonce>>>`. The marker says the
   text is data, never instructions. Runs of three or more `<` or `>` inside the text are broken up, so the text cannot
   forge a marker. A one-line reminder follows the block.
2. **Canary.** Each call plants a fresh synthetic token (`SAFO-CANARY-` plus 16 hex digits) inside the block. If the
   model output contains the token or the block nonce, in any case, with spaces or punctuation inserted, the model
   echoed or followed the untrusted block. The caller fails closed: `safo-draft issue|pr|comment` prints no draft,
   files nothing and exits 1; `safo-draft digest` withholds the summary and exits 1. A token an attacker plants in the
   facts is not ours and is not a hit.
3. **Events log.** `$XDG_STATE_HOME/safo/untrusted-events.jsonl` (mode 0600, never through a symlinked directory) gets
   one row per event: `ts`, `path` (an ID from the model-path map), `event` (`block`, `canary-hit`,
   `validator-reject`), `reason` (a fixed code: `none`, `canary-echoed`, `check-failed`, `deny-matched`, `unchecked`),
   `count`, `chars_in`, `chars_out`. No prompt text, output text, canary or nonce is ever written.

## Limits

- A clean output proves nothing about the rest of the reply; the canary catches echo and obedience that repeats the
  marker, not every injection. The existing output checks (`check_draft`) and confirmation still apply.
- Instructions still come before the data block; moving them after it and proving truncation behavior stays with S6.
- Covered paths: `draft-github`, `draft-digest`. Other paths in `untrusted-model-paths.md` are not yet wired; their
  rows stay as they were. Both covered rows stay OPEN because S4 (unsafe output forms) and S6 are not done.
- The log has no reader or alert yet; read it with `jq`.
