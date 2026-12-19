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
safo-audit-chain export --ledger audit/events --after-seq 1 --limit 100
```

The first append requires both files to be absent. Each append writes the
ledger and publishes a sibling checkpoint for the new tip. Each line holds at most 16 KiB including
the newline. Use a JSON object for detail. Omit credentials everywhere.
The writer rejects keys resembling tokens, secrets, passwords, private keys
or API keys even inside arrays. It cannot recognize every sensitive value.

## Verify and preserve a checkpoint

Sequence numbers start at one. The first previous hash is 64 zeros. Each
entry links to the prior SHA-256 digest. To reproduce a digest, omit
`entry_hash`, sort the keys, escape non-ASCII characters, use compact JSON
and hash the UTF-8 bytes without a newline.

Every operation on an existing ledger verifies the entire chain and requires
its sibling checkpoint. A missing checkpoint stops even a checkpoint update.
If publication fails, the ledger may already contain the new entry. Check
both files before retrying. Exit code 2 means the command failed.
Preserve the files and compare them with an independent copy before recovery.
To recover after a storage fault leaves an uncheckpointed or partial tail, run
`safo-audit-chain recover --ledger audit/events --anchor-seq N --anchor-hash HEX`
with your trusted external tip (or `--anchor-seq 0` with 64 zeros to clear a
failed unanchored first append).

The `checkpoint` command refreshes the sibling file.
The file records schema version 1, entry count, tip sequence, tip hash and
creation time in Unix seconds. Save the exact file for hardware signing.
Signing and signature verification are external steps.

Keep the latest trusted tip independently. Anyone who can replace both
local files can roll them back together. For both `verify` and `export`,
supply `--anchor-seq N` and `--anchor-hash HEX` together using the saved
`tip_seq` and `tip_hash`. The sequence must be positive and the hash must
contain exactly 64 lowercase hexadecimal digits. The entry at that sequence
must exist and match, even when the ledger has grown.

## Forward records one way

Export verifies the whole ledger before emitting any JSON lines. The
`--after-seq` cursor defaults to zero. A cursor at the tip returns no
records. A cursor ahead of the tip fails. Each page contains at most
`--limit` records (default 1000, range 1 to 10000). Use the last delivered
sequence as the next cursor.
Advance the cursor only after durable delivery. The example exports just
the second event. A local forwarder can also call `export_since` and use
`format_syslog_event` for each message. Give the forwarder permission to
submit records only. The receiver needs no workstation access. These
commands open no network connections.
