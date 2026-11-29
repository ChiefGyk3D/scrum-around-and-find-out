# Model output validation

Model replies are untrusted input. `src/safo/modelout.py` is the shared boundary used before a caller parses or displays
a reply. A caller chooses a byte limit and a declarative `Schema`, then handles `ModelOutputRejected` by failing closed.

## Rules

| Value | Accepted | Rejected |
|---|---|---|
| JSON reply | Strict JSON, or strict JSON inside one outer Markdown fence | Oversize input, preambles, suffixes, nested fences, malformed or truncated JSON, duplicate keys, nonfinite numbers, excessive nesting, the wrong top-level type, missing or extra fields, and field type or bound failures |
| Closed label | One exact string from the caller's fixed list | Every other string and every non-string value |
| Bounded text | A string within the character limit that contains only the forms the caller explicitly permits | Links, rendering markup, shell constructs, control characters and bidirectional override characters |

The link rule recognizes URI schemes with `://`, common schemes without slashes, bare `www`, and domain-like tokens.
It also rejects `hxxp` and `[.]` defanging. Those forms are included because they commonly carry a destination while
trying to evade a direct link check. Permissions for links and markup are separate. Shell constructs and invisible
controls are rejected under every option.

The validator rejects text instead of cleaning it. In particular, it does not extract JSON from prose, repair commas,
remove unsafe spans, or select the first line. The byte cap and nesting cap are checked before JSON parsing. One outer
fence is the only retry.

## Adding a model path

1. Add the path to `MODEL_PATHS` and leave it OPEN until its caller test proves the boundary is used.
2. Define the smallest closed schema or closed label list at the caller. Set a byte or character limit from that
   caller's contract.
3. Call the shared validator before any field is parsed, displayed, logged, or used. Catch `ModelOutputRejected` at the
   caller's existing fail-closed boundary.
4. Add valid and hostile tests, including a test through the caller. Revert each rule class and confirm its test fails.
5. Regenerate `docs/untrusted-model-paths.md` with `python scripts/gen_model_paths.py --write`. Mark a row CLOSED only
   after the caller test passes.

## Safe rejection records

The `reason` attribute on `ModelOutputRejected` is a stable code such as `too_large`, `duplicate_key`, `link`, or
`label_not_allowed`. The exception may carry only a field name or count. It never carries the raw reply.
`RejectionCounter` aggregates reason codes only, so logging its `counts` cannot disclose model text.
