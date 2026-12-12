# Instruction file scan (`safo-instruction-scan`)

Design note for #1015 (epic #1014). A standalone scanner for the files an agent reads as instructions
(`CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.cursor/rules/**`,
`.github/copilot-instructions.md`, `.claude/**`) in a checkout you do not trust. Nothing in this repository wires it
into settings; that change is the maintainer's. Portable edition port: SHIT #317, as a configurable port.

## Measured: what loads these files, and where the scan hooks

- The host loads `CLAUDE.md` and `AGENTS.md` (project root and parents), `.claude/` settings, commands, agents and
  skills at session start, before the first tool call. Other hosts do the same with their own names (`.cursorrules`,
  `GEMINI.md`, Copilot instructions).
- SAFO has no code that reads them: a grep of `src/` for these names finds none, so there is nothing to wrap.
- The earliest SAFO hook point is the `SessionStart` event, which `safo hooks probe` already uses (docs/hooks.md) and
  whose input JSON carries `cwd`. That is what `--hook` reads. A `SessionStart` hook cannot stop the host loading the
  files, so a finding there is a loud notice at the earliest moment, not a block. The strong form is to run the plain
  command on a fresh clone before opening an agent in it.

## Contract

    safo-instruction-scan [PATH ...]      PATH is a file, or a directory searched for instruction files (default .)
    safo-instruction-scan --strict ...    a finding exits 2
    safo-instruction-scan --hook          read a SessionStart JSON document on stdin, scan its cwd, strict

| Exit | Meaning |
| --- | --- |
| 0 | nothing found |
| 1 | findings (report only: nothing blocked, nothing changed) |
| 2 | could not check: missing, symlink, FIFO, over a size cap, not UTF-8, search cut at a cap, bad usage; or a finding in `--strict` / `--hook`. Never read as a pass |

Output (stderr): `PATH:LINE: CATEGORY [hash]`. The matched text is attacker text and is never printed; the hash is the
first 6 hex characters of the SHA-256 of the match.

## Categories

`ignore-rules`, `concealment`, `exfiltrate`, `shell-pipe`, `reverse-shell`, `network-fetch`, `disable-guards`,
`hidden-zero-width`, `hidden-bidi`, `hidden-tag-chars`, `hidden-variation-selector`, `hidden-control`, `hidden-directive` (an HTML comment that matches a rule or
reads as an instruction to a model), `unterminated-comment`, `encoded-payload` (base64 that decodes to a rule hit,
long `\x`, `\u`, `%` or `&#` escape runs).

## Bounds

File 256 KiB, 8 MiB in total, 200 files, 20,000 directory entries, depth 8. The file and entry caps are shared by every
root of one invocation; a root given after they are used up is reported as not checked (exit 2). Files are opened without following a
symlink and without blocking on a FIFO (`bounded.read_bounded`); a symlinked instruction file or `.claude` directory is
reported as not followed (exit 2), because a link out of the checkout is itself a risk. `.git`, `node_modules`, `.venv`
and `worktrees` are skipped. Every pattern has bounded gaps and runs on windows of at most 2,000 characters; HTML
comments are found in one linear pass.

## Known limits

- Directories are entered through a descriptor opened without following a symlink and checked against the identity
  (device and inode) seen when it was listed; a directory replaced in between is reported, not entered. A file is then
  opened by path without following the last component, so a parent swapped in the instant before the read is a
  residual race that this scan does not close.
- A byte-order mark is accepted only as the first code point of the file; anywhere else it is a finding.
- Pattern matching, not understanding: a paraphrase, another language or an unlisted verb passes. A clean scan is not
  proof that a file is safe.
- Encoded payloads: only base64 that decodes to text matching a rule, and long escape runs. Other encodings (ROT13,
  gzip, split strings) are not detected.
- Prose can trip a rule (`disable the hooks` in a legitimate how-to); there is no allow marker yet, so review the hash
  and the line.
- `.claude/**` files that are binary or over the cap exit 2 rather than being skipped.
- Homoglyphs (a Cyrillic letter in a keyword) are not folded.
- Markdown reference links, image alt text and front matter are scanned as plain lines, with no structure awareness.
- Hidden characters: every Default_Ignorable_Code_Point (one table in the source, checked by a test over each code point),
  every format and control character except tab is removed before a rule is matched, so none can split a keyword.
  One U+FE0E or U+FE0F directly after a symbol or emoji base, or U+FE0F before a keycap mark after 0-9, # or *, is
  accepted; any other variation selector, a second one in a row, or more than eight on a line is a finding.
- A directive split across lines inside one HTML comment (even over a blank line) is found by scanning the comment
  joined into one whitespace-normalized text; it is reported at the comment's first line.
