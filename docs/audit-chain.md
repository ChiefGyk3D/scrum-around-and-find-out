# Audit chain

Create a private directory you own. Keep the ledger and its checkpoint together.
Use mode `0700` for the directory and `0600` for both files. The commands
also accept group access restricted to your verified private group.
Use direct paths without symbolic links.

```sh
mkdir -m 700 audit
safo-audit-chain append --ledger audit/events --event start --actor runner --detail '{"job":42}'
safo-audit-chain verify --ledger audit/events --json
safo-audit-chain checkpoint --ledger audit/events --json
safo-audit-chain append --ledger audit/events --event finish --actor runner
safo-audit-chain export --ledger audit/events --after-seq 1
```

The first append creates the file. Each line holds at most 16 KiB including
the newline. Use a JSON object for detail. Omit credentials everywhere.
The writer rejects keys resembling tokens, secrets, passwords, private keys
or API keys even inside arrays. It cannot recognize every sensitive value.

## Verify and preserve a checkpoint

Sequence numbers start at one. The first previous hash is 64 zeros. Each
entry links to the prior SHA-256 digest. To reproduce a digest, omit
`entry_hash`, sort the keys, escape non-ASCII characters, use compact JSON
and hash the UTF-8 bytes without a newline.

Verification checks the entire file and any sibling checkpoint before an
append, export or checkpoint update. Exit code 2 means the command failed.
Preserve the files and compare them with an independent copy before recovery.

Checkpointing adds the suffix `.checkpoint.json` to the ledger path.
The file records schema version 1, entry count, tip sequence, tip hash and
creation time in Unix seconds. Save the exact file for hardware signing.
Signing and signature verification are external steps.

An intact checkpoint detects removal or replacement of the prefix it covers.
A complete tail removed after that point can still look valid. Anyone who
can replace both local files can also roll them back together. Preserve
checkpoints independently and compare with the latest trusted copy.

## Forward records one way

Export emits verified JSON lines in order. The default cursor is zero.
Advance the cursor only after durable delivery. The example exports just
the second event. A local forwarder can also call `export_since` and use
`format_syslog_event` for each message. Give the forwarder permission to
submit records only. The receiver needs no workstation access. These
commands open no network connections.
