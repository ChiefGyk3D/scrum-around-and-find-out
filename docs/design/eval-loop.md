# Closed-loop evaluations, guard replay gate, red-team D6, diff-pack, and typed handoffs

Tracking issue: `ChiefGyk3D/scrum-around-and-find-out#1306` (Gaps 16-20, 41-42, 45).
Portable sister-project parity: `ChiefGyk3D/Strategic-Herding-of-IT-Tasks#440`.

## CIA triad impact and hardening level

- Confidentiality: Promoted fixtures are scrubbed through `src/safo/briefscan.py` and fail closed whenever an unredactable secret, private IP, private hostname, callsign, grid square, or deny-list term remains. Replay fixtures for non-credential surfaces refuse unsanitized inputs. Red-team runs reject any non-loopback or remote target URL. All written state files use mode `0600` with `O_NOFOLLOW` atomic writes.
- Integrity: Every sealed artifact (promoted fixtures, review queues, replay reports, finding stores, and handoff envelopes) carries a canonical SHA-256 digest checked in constant time. JSON parsing uses `src/safo/bounded.py` (duplicate-key rejection, finite numbers only, depth and byte caps) and strict field allowlists. Security-critical diff hunks are prioritized using `src/safo/frameworks.py` and fail closed when a budget would truncate critical security hunks.
- Availability: Tier-0 deterministic code baselines run 100% offline with zero GPU or network assumptions, bounded file sizes, bounded record counts, and explicit 6-state capability availability policies (`disabled`, `unconfigured`, `ready`, `busy`, `unavailable`, `unknown`).
- Hardening level: Proportional Tier-0 fail-closed offline baseline with strict schema validation, descriptor-safe `O_NOFOLLOW` I/O, and revert-proof unit and adversarial tests.

## Architecture and modules

1. `src/safo/eval_loop.py` (Gaps 16, 18, 20):
   - Step-level multi-turn trajectory scoring (`score_trajectory`, `evaluate_trajectories`): scores tool-call efficiency, retries, loops, approval ask timeouts, guard-deny ratio, wrong-file edits, and turns to green CI strictly in code.
   - Failure-to-fixture promotion (`promote_failure_to_fixture`, `write_promoted_fixture`): runs every text field through DLP redaction and post-scan verification, failing closed on `Unredactable` hits. Promoted regex fields (`required_format` and `forbidden`) are restricted to quantifier-free, wildcard-free finite literal and anchored alternations (max 256 chars, max 64 expanded strings) and fail closed on any DLP hit.
   - Review queue with failure-taxonomy tags (`build_review_queue`, `record_review_verdict`, `verify_review_queue`, `run_interactive_review`): tags wrong outputs (`truncation`, `hallucination`, `wrong-tool`, `guard-fp`, `guard-fn`, `loop`, `timeout`, `other`) while preserving SHA-256 binding to `runs.jsonl` and each output.
   - 6-state capability resolver (`resolve_capability_policy`): enforces `degrade_to_deterministic`, `fail_closed`, or `prompt_owner` with zero silent cloud fallback for `private` or `sensitive` data.
2. `src/safo/replay_gate.py` (Gap 17):
   - Offline on-demand / CI-ready guard-capture replay gate CLI exercising `rmguard`, `briefscan`, `instrscan`, and `dispatch` against sanitized JSONL fixtures using an isolated synthetic configuration (wiring a repository corpus and baseline into a required PR workflow is tracked as a separate follow-up).
   - Counts `skipped_omitted` records separately so omitted capture records never count as passes.
   - Computes class-specific false-positive (`expected_allow + expected_warn` denominator) and false-negative (`expected_deny + expected_warn` denominator) rates, rule drift, and baseline coverage/regression deltas (`compare_replay_reports`).
3. `src/safo/redteam.py` (Gap 19 / D6 `#663`):
   - Offline adversarial corpus runner covering all 20 OWASP LLM (`LLM01`-`LLM10`) and OWASP Agentic (`ASI01`-`ASI10`) categories across `instrscan`, `briefscan`, `rmguard`, `dispatch`, and `dlp_policy`.
   - Includes both attack cases and benign controls to measure block rate and false-block rate against strict regression floors.
   - Target validator (`validate_owned_target`) accepts offline guard surfaces and explicit loopback URLs (without userinfo); built-in offline execution refuses URL targets unless a caller supplies an explicit custom evaluator.
4. `src/safo/diff_pack.py` (Gaps 41-42):
   - Semantic diff packing (`pack_diff`): ranks security-critical paths first via `src/safo/frameworks.py`, preserves Git mode/rename/copy/binary metadata, compresses lockfiles and generated artifacts to one-line metadata summaries, groups hunks by file and symbol, and enforces a deterministic offline heuristic token budget (accounting for all rendering separators).
   - Cross-round finding deduplication (`finding_fingerprint`, `deduplicate_findings`, `load_finding_store`, `save_finding_store`): standalone engine and `safo-eval diff-pack dedup` CLI computing deterministic SHA-256 fingerprints across monotonically advancing review rounds and tools, tracking `new`, `repeat`, `reopened`, `s3_repeat`, and `fixed` states (wiring into `safo-review-gate` receipts is tracked as a separate follow-up).
5. `src/safo/handoff_envelope.py` (Gap 45):
   - Strict typed handoff envelopes (`build_handoff_envelope`, `parse_handoff_envelope`, `evaluate_handoff_attempt`) for `implementer`, `reviewer`, and `coordinator` transitions.
   - Binds 40-char commit SHA, repo-relative changed files, consistent test commands and exit codes, cleanup report, CIA impact, and canonical SHA-256 digest.
   - Enforces one bounded retry (`attempt=1` -> `retry`, `attempt>=2` -> `escalate`).

## CLI usage

All modules are runnable offline via `safo-eval` subcommands (or `python3 -m`):

- `safo-eval trajectory --input PATH [--json]`
- `safo-eval promote --id TASK/SLUG --task TASK --input-file PATH --fact TEXT --out PATH [--json]`
- `safo-eval review --queue PATH [--runs PATH] [--item ID --verdict ok|wrong --tags TAGS] [--interactive] [--json]`
- `safo-eval replay --corpus PATH [--baseline PATH] [--max-fp 0] [--max-fn 0] [--min-cases 1] [--json]`
- `safo-eval redteam [--corpus PATH] [--surfaces LIST] [--min-block-rate 1.0] [--max-false-block-rate 0.0] [--json]`
- `safo-eval diff-pack pack --diff-file PATH [--budget 24000] [--json]`
- `safo-eval diff-pack dedup --findings PATH [--store PATH] [--round 1] [--json]`
- `safo-eval handoff validate --file PATH [--attempt 1] [--expected-commit SHA] [--json]`

## Exit codes

- `0`: pass / valid.
- `1`: gate failure (trajectory threshold failure, replay FP/FN regression, red-team floor breach, or invalid handoff attempt).
- `2`: malformed, untrusted, symlinked, oversize, tampered, or unsanitized input (fail closed).
