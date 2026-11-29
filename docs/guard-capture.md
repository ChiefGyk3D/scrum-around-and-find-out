# Guard command capture

Guard capture is the opt-in, local-only measurement input for stage 0 of the
[decode-to-execution guard design](decode-guard-flow.md). It does not add, remove or change a guard rule. The guard
fixes and delivers its answer first; capture then gets at most 500 ms and never past the guard's hard deadline. A capture error or timeout increments an
in-memory failure count and cannot change that answer.

## Enable it

Capture is off unless the user's strict `agents.yaml` contains all intended settings explicitly. An environment
variable cannot enable it.

```yaml
guard_capture:
  enabled: true
  max_bytes: 8388608
  retention_days: 7
  directory: /absolute/owner-only/path/guard-capture
```

`enabled` defaults to `false`; `max_bytes` defaults to 8 MiB; `retention_days` defaults to seven; and `directory`
defaults to `~/.local/state/safo/guard-capture`. The configured directory must be an absolute path. Unknown keys and
wrong types make the configuration invalid.

The directory is created as mode `0700`. SAFO refuses a link, a directory not owned by the effective user, or one with
any group or other permission. Capture files are mode `0600`, opened without following links and written through their
checked descriptors. Each JSON line has a UTC timestamp, tool kind, verdict, rule, a record id made from the redacted
text hash plus a persistent counter, and either `text` or `text_omitted`.

## Redaction and omission

Before storage, capture uses the same credential and private-data detectors as `safo-brief-scan`. Exact credential
matches are replaced by the fixed text `[REDACTED]`, then the result is scanned again. If any detector remains, the
scanner raises or times out, or the command is over 64 KiB, SAFO stores no command text. The row keeps only its id,
timestamp, verdict and an enumerated `text_omitted` reason. Capture never reads or records environment values.

At each write, files older than `retention_days` are deleted. When retained bytes exceed `max_bytes`, the oldest
capture files are deleted first. These files can still contain private command structure after redaction: never commit,
publish, attach or paste them.

## Count or wipe it

```sh
safo hooks capture-status
safo hooks capture-wipe
```

`capture-status` prints file, record and byte counts only. It never prints command text. `capture-wipe` deletes only
the recorder's `capture-*.jsonl` files from the configured directory and reports the count. Nothing in this feature
has a network path: captured data never leaves this machine unless a person copies it elsewhere.

