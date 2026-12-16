# Write surface

A check that reads edits (the no-weakening check, a commit check) only sees a tool whose call shape it understands. A write tool it cannot read is a silent bypass. `safo write-surface` lists, per client, the tools that can change a file and says which ones SAFO can read.

```
safo write-surface
safo write-surface --check claude-code Edit --input '{"file_path": ".github/workflows/x.yml", "old_string": "a", "new_string": "b"}'
```

The list exits 0. `--check` exits 0 only when the call is clean; it exits 1 when the edit is flagged or the tool is unsupported, because an unread edit is never reported as clean.

## What is mapped

| Client | Tool | State |
|---|---|---|
| claude-code | Edit | covered: `file_path`, `old_string`, `new_string` |
| claude-code | Write | covered: `file_path`, `content` (the old text is not in the call, so any enabled key in the new content counts) |
| claude-code | MultiEdit | covered: `file_path` and a list of `old_string`, `new_string` pairs |
| claude-code | NotebookEdit | covered: `notebook_path`, `new_source` |
| codex-cli | apply_patch | UNSUPPORTED: payload shape not captured (#1103 Step 0) |
| codex-cli | shell | UNSUPPORTED as an edit: a command, seen only by the command checks |
| antigravity-cli | any write tool | UNSUPPORTED: no tool names or shapes verified (#1103) |

Any other tool name, an unknown client and a call that lacks the expected fields are also reported unsupported. The Codex and Antigravity rows change only after captured payloads exist; no shape is guessed.

## The reader

For a file under `.github/workflows/` (`.yml` or `.yaml`), an edit is flagged when it adds a line that sets the `continue-on-error` key (or a `*-continue-on-error` input) to anything but a plain false. This is the reader that proves each covered shape reaches a check; it does not replace the no-weakening guard.
