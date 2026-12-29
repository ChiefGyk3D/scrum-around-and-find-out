# safo-threads

`safo-threads` lists the open review threads of a pull request and answers them from a file: a reply by REST, a
resolve by one GraphQL mutation per thread. It is a separate entry point (like `safo-ship`), not a `safo` subcommand,
so the dispatch guard's `TOP_LEVEL_COMMANDS` is untouched. It never reads or prints a token: `gh` holds the
credential.

## list

```
safo-threads list OWNER/NAME PR
```

Prints every unresolved thread, outdated ones too (marked `[outdated]`, because `safo-ship` counts an unresolved
outdated thread as blocking), grouped by file: the first comment's id, `file:line`, its 12-hex SHA-256 `[digest:...]`
computed over the ordered, length-prefixed transcript of every comment in the thread, the author, the full comment body
(never truncated to an unread summary), and an indented `reply <id> <author>: <body>` line for every follow-up comment
in the thread. A thread with more than 100 comments fails closed with exit 4 instead of silently truncating. Resolved
threads are dropped. Whitespace in each body becomes a space and every control or format character is written out as an
escape through the output module, so a comment cannot start a workflow command or move the cursor.

## apply

```
safo-threads apply OWNER/NAME PR DISPOSITIONS.json
```

The file is a JSON list enforcing the standing read-first and severity triage policy (#1330). Every row requires:

- `comment_id`: positive integer printed by `list` (the thread's first comment id).
- `comment_digest`: exact 12-character lowercase hex digest printed by `list` (SHA-256 prefix over the full ordered
  thread transcript; fails closed if any comment was added, edited, or unread).
- `severity`: one of `critical`, `high`, `medium`, `low`. When any comment in the live thread carries an explicit
  severity label (`Severity: Critical`, `[High]`, `**High**`, or a line-leading `Critical:` / `High:` / `Medium:`),
  `severity` cannot be downgraded below that detected floor.
- `action`: one of `reply`, `reply_resolve`, `skip`.

Non-`skip` rows (`reply`, `reply_resolve`) also require:

- `resolution`: one of `fix`, `wontfix`, `ignore`, `defer`, `escalate`, `note` (`ignore` is always refused).
- `body`: non-empty reply text (at most 2000 characters, no NUL, valid UTF-8).

Optional policy fields (required depending on severity and resolution):

- `fix_commit`: 7-40 lowercase hex git commit SHA (non-degenerate; required for `critical` and `high` `fix`
  dispositions; only allowed when `resolution` is `fix`; verified before any write to uniquely match an actual commit
  SHA on the pull request).
- `rationale`: concrete visible explanation (at least 12 base visible characters with at least 6 alphanumeric
  characters after collapsing whitespace and excluding combining marks, at most 1000 characters, rejecting
  invisible/format/control Unicode padding).
- `owner_approved`: strict JSON boolean (`true` required before `reply_resolve` on a non-`fix` `medium` finding; never
  allowed to bypass `critical` or `high` fix requirements).

```json
[
  {
    "comment_id": 1001,
    "comment_digest": "5a21d0c18242",
    "severity": "high",
    "action": "reply_resolve",
    "resolution": "fix",
    "fix_commit": "a1b2c3d",
    "body": "Fixed in a1b2c3d."
  },
  {
    "comment_id": 1002,
    "comment_digest": "9f86d081884c",
    "severity": "medium",
    "action": "reply",
    "resolution": "escalate",
    "rationale": "Changing the public CLI schema needs owner confirmation first.",
    "body": "Escalated to owner before resolving."
  },
  {
    "comment_id": 1003,
    "comment_digest": "2c26b46b68ff",
    "severity": "low",
    "action": "reply_resolve",
    "resolution": "note",
    "rationale": "Noted style preference; keeping existing helper name for parity.",
    "body": "Noted; keeping existing helper name for caller parity."
  },
  {
    "comment_id": 1004,
    "comment_digest": "4e07408562be",
    "severity": "low",
    "action": "skip"
  }
]
```

- `reply` posts the body as a reply (`POST repos/OWNER/NAME/pulls/PR/comments/ID/replies`).
- `reply_resolve` posts the reply, then resolves that thread with one `resolveReviewThread` mutation.
- `skip` does nothing (must not carry `body`, `resolution`, `fix_commit`, `rationale`, or `owner_approved`).

### Severity triage policy

- **Read first**: every row must carry the live 12-hex `comment_digest` printed by `safo-threads list` over the full
  thread transcript. If any comment in the thread changed, a follow-up comment arrived, or the thread was unread,
  `apply` fails closed with exit 3 before writing anything.
- **No silent severity downgrade**: if any comment in the thread contains an explicit severity marker (`Severity:
  Critical/High/Medium`, `[Critical]`/`[High]`/`[Medium]`, `**High**`, or a leading `Critical:`/`High:`/`Medium:`),
  `apply` refuses any lower `severity` with exit 3.
- **Critical / High**: dismissing (`wontfix`, `ignore`, `defer`, `note`) is blocked. Resolving (`reply_resolve`)
  requires `resolution: "fix"` and a `fix_commit` verified on the pull request. `reply` without resolving allows `fix`
  (with verified `fix_commit`) or `escalate` (with concrete `rationale`). `owner_approved` cannot bypass this rule.
- **Medium**: `fix` is allowed for `reply` and `reply_resolve`. Non-fix dispositions (`escalate`, `defer`, `wontfix`)
  require concrete `rationale`, and resolving (`reply_resolve`) additionally requires `owner_approved: true`. `ignore`
  and `note` are blocked.
- **Low**: `fix` is allowed. Non-fix dispositions (`note`, `wontfix`, `defer`, `escalate`) require concrete `rationale`
  and emit a `noted <id> [low/<resolution>]` audit line. `ignore` is blocked.

### What is refused, before any write

The file is read as bounded JSON (at most 256 KiB, a regular file only, no symlink, no FIFO; duplicate keys, `NaN` and
deep nesting refused). It is refused, exit 3, when it is not a non-empty list of at most 200 rows, a row has an
unknown key or missing required field, a `comment_id` is not a positive integer or is repeated, a `comment_digest` is
malformed or does not match the live thread transcript, a `severity` is below the thread's detected minimum severity,
a `severity`/`action`/`resolution` is invalid or violates the severity triage policy, a `fix_commit` does not uniquely
match a commit on the pull request, a body or rationale fails text/visibility/length checks, `skip` carries forbidden
fields, or a `comment_id` is not an unresolved thread (outdated or not) of that pull request (the same set `list`
shows, looked up with one GraphQL query of 50 threads a page, at most 20 pages, up to 100 comments per thread). Every
GraphQL response container (`dict`/`list`/`bool`) is validated strictly, and a bad row anywhere means nothing is
written.

### After the first write

Writes run one at a time. The first failure stops the run and prints how many were done. A reply is never retried (a
POST of unknown outcome could double-post), and a thread is resolved only after its reply was accepted. If the reply
posted but the resolve did not (the answer must say `isResolved` is true), the error says so: resolve that thread by
hand or put it in a new file as `skip` later.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | done |
| 2 | usage: bad repository name or number |
| 3 | the dispositions file is refused; nothing was written |
| 4 | a read from GitHub failed, or `gh` is missing; nothing was written |
| 5 | a write failed; earlier writes in the run stand and are printed |

Each `gh` call has a 60 second timeout, stdin closed and no shell. The error line for a failed call carries the exit
code only, never `gh`'s own output, which can echo request text. Tests: `tests/test_threads.py`, against a fake `gh`.
