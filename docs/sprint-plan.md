# Sprint planning metadata

Stage 1 provides an offline JSON manifest loader and immutable proposal models; it does not provide a command or board access. The manifest is an object keyed by `owner/repo#number`. Each item requires `dependencies` (issue IDs), `gates` and `costs`. Gates and costs are either null (unknown) or arrays; an empty array explicitly declares none. A gate has `kind` and `reference` (nullable). A cost has `category`, `amount`, `unit`, `payer`, `cap` and `evidence`; all except category can be null. Text is data and is never executed.

The loader rejects invalid or unknown fields, duplicate JSON keys, excessive input, text or nesting, missing dependencies and cycles. It limits manifests to 500 items and 2,000 edges. The plan digest covers the manifest and proposal using canonical JSON and SHA-256. This stage does not interpret gate categories or establish approval.

The portable edition should make providers and policy configurable.

The configured read budget is a later-stage limit: the mapped-card snapshot adapter and approval preflight must enforce it before board reads and writes. Stage 1 has no board-read entry point.
