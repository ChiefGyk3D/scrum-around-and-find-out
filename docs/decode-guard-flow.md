# Decode-to-execution guard: flow design

Status: design note for issue #645, related to #486. No rule change is included.

## Problem

The shell guard currently recognizes protected words in submitted command text. The closed PR #646 tried to add a
decode-to-execution rule by denying any command that contained both a decoder name and a possible execution target.
That rule was fail closed, but it did not prove that decoded bytes reached the target. It denied ordinary data, such as
a commit message that mentioned a network client and a hex escape, and about 20 existing allow-tests.

Fourteen fix passes and five adversarial reviews also found repeated differences between the guard's tokenizer and the
shell that would run the command. Adding more names and heuristics did not make those readings converge. The new rule
must decide from data flow: deny when decoder output can reach execution, allow quoted arguments of proven data
commands as data, and deny syntax whose flow cannot be established.

### Goals

1. Deny when bytes from a decoder can flow to a shell, interpreter, sourced file, or directly executed path.
2. Fail closed on syntax, expansion, command behavior, or flow that the model does not understand.
3. Bound input size, token count, nesting, graph size, work per node, and wall-clock time.
4. Preserve every existing allow-test. This is a release gate, not an aspiration.
5. Treat words inside quoted arguments of a proven data command as data unless that command or option can execute.
6. Give every deny a stable class without repeating submitted text.
7. Make parser agreement and false-positive claims measurable before enforcement changes.

### Non-goals

- This guard is not a sandbox and does not inspect a script or binary that a command merely names.
- It does not resolve aliases, functions, startup files, environment values, filesystem races, or remote behavior.
- It does not prove that arbitrary utilities are inert from their names.
- It does not decode payloads or execute submitted commands during classification.
- It does not relax the protected-word rule or the file-based handoff documented for #486.

### Reading-difference classes from PR #646

Each class below gets one canonical fixture. The list names each class once.

- POSIX quote concatenation and quote removal.
- Parameter expansion, including a command word assembled from values and suffixes.
- Backslash-newline continuations, including odd and even backslash runs and quoted contexts.
- Dynamic command words from variables, globs, brace forms, ANSI-C quoting, and substitutions.
- Command substitution and process substitution, including a substitution used as the command word.
- Escape decoding whose format or argument is dynamic, including `printf %b` and `echo` escape modes.
- Decoder names in command position versus quoted data, comments, or arguments of another command.
- Wrapper and reserved-word option parsing, assignments, and command selection.
- Newlines, lists, pipelines, compound commands, functions, and branch boundaries.
- Here-documents and here-strings, including quoted delimiters and substitutions in bodies.
- Exec-style carriers whose arguments contain another command.
- Inline interpreter code and the difference between raw spelling and the final argument value.
- Data commands with execution features, as demonstrated by text processors in the review history.
- A file written, made executable, then invoked by a path not present in a sink-name list.
- Unreadable-input fallback and early prefilters that allowed before the complete parse.
- Allowlist members whose options, scripts, plugins, or callbacks can execute.

## Precise flow model

The classifier builds a bounded directed graph. A node is a command, expansion, redirection, file identity, or data
value. An edge means bytes produced at the source can become bytes consumed at the destination without an intervening
proof that they remain inert data. A deny requires a path from a source to a sink. An unmodeled edge on a possible path
is a separate fail-closed deny, `decode-flow-unmodeled`.

Quoted text is not automatically safe. It is data only when the parser proves that it is an argument to a command form
whose accepted grammar has no execution feature for that option position. Conversely, the mere presence of a decoder
and a sink in disconnected statements is not a flow.

### Sources

| Source class | Accepted source forms | Unreadable or dynamic form |
| --- | --- | --- |
| Decoder commands | Exact, normalized decoder identity and accepted decode options already covered by guard tests | A dynamic command or option creates an unmodeled possible-source edge |
| Escape decoders | Accepted `printf` and `echo` escape forms, and ANSI-C quoted words | A dynamic format, escape mode, or value creates an unmodeled possible-source edge |
| Inline interpreters | `python -c`, `perl -e`, `ruby -e`, `node -e`, and `php -r` when their output flows to a carrier that executes | The program text is always unreadable to this guard; it is not pattern-matched or treated as proved inert |

An inline interpreter in one of the listed forms is therefore a possible decoder source whenever its output can reach
an execution carrier, even when the guard cannot recognize a decode operation in its program text. If that unreadable
program text feeds an execution sink, the path is unmodeled and denied as `decode-flow-unmodeled`. For example,
`python -c '...' | sh` is denied without attempting to interpret the Python program.

Decoder names appearing only in a quoted argument to a proven data command, a comment, or inert prose are not sources.

### Carriers

The graph models these carriers when every endpoint and option is in the accepted grammar:

- A pipe connects standard output of one pipeline element to standard input of the next.
- Process substitution connects the substitution's output or input to the redirection-like consumer.
- Command substitution creates a value edge. When that value is used as a command word, it also creates an execution
  edge and is a sink.
- A redirection from decoder output to one literal file identity, followed in the same parsed command by sourcing or
  direct execution of that identity, creates a file edge. Dynamic paths, aliases, links, and later invocations outside
  the submitted command are unmodeled.
- A here-document or here-string feeding an accepted shell or interpreter form creates a value-to-interpreter edge.
  Expansion in an unquoted here-document is modeled only for the accepted expansion subset.
- `eval` turns its joined argument value into shell input and is an execution carrier and sink.
- `xargs` and accepted exec-style forms turn selected arguments or standard input into command arguments. Only exact
  option grammars are modeled. Unknown options or command selection are unmodeled.
- Accepted `exec`-style wrappers carry control to one statically identified command. Wrapper options are parsed by the
  restricted grammar, never skipped heuristically.

Lists, groups, branches, loops, and functions establish ordering and reachability, not byte flow by themselves. The
model is path insensitive for control flow: if any reachable branch has a source-to-sink path, it denies.

### Sinks

- Shells and interpreters that read commands or code from standard input, a here-document, a here-string, `-c`-style
  arguments, or an equivalent accepted option.
- `eval`, `source`, and `.` when their input may contain source bytes.
- Command substitution used as a command word.
- Direct execution of a literal path that was written from source bytes in the same parsed command.
- An accepted exec-style carrier when its selected command is one of these sinks.
- An execution engine that runs code named by an argument or by standard input. `pytest` and `make` are execution
  engines, not data commands: test-module operands and make targets or input can select code to run. If a decoder source
  reaches such an engine's arguments or input, deny unless a positive command grammar proves the path inert; an engine
  without that grammar is an unmodeled carrier and the path is denied.

A shell or interpreter name used only as quoted data is not a sink. A path executed without a same-command file edge is
outside this rule unless another modeled source reaches it.

### Modeled versus unmodeled edges

Model only an edge whose producer, consumer, option grammar, redirection, and word value are all static under the
accepted grammar. Deny as unmodeled when a possible source-to-sink path depends on variable values, aliases, functions,
startup files, dynamic command words, dynamic file identities, unparsed inline code, unknown options, plugins,
callbacks, sourced files not present in the command, or any command form outside the accepted subset.

An unreadable command with no possible source is outside this rule and proceeds to the other guard rules. A command
with a possible source and an unreadable remainder fails closed. This keeps fail-closed behavior scoped to the risk the
rule owns and avoids making all unusual shell syntax a decode-rule denial.

## Candidate architectures

### A. Project-owned restricted grammar

Parse only a small shell subset and deny possible decode flow outside it as unreadable. The subset needed by the
repository's existing real-command and allow-tests is:

- simple commands with literal command words, assignments, plain options, literal paths, and single- or double-quoted
  arguments;
- comments, backslash escapes, ordinary line continuations, newlines, `;`, `&&`, and `||`;
- pipelines and `<`, `>`, `>>`, file-descriptor, here-string, and here-document redirections;
- command and process substitution, only to identify their graph edges and recurse within the same subset;
- groups, subshells, `if`, `case`, `for`, `while`, `until`, and function bodies for conservative reachability;
- the exact wrapper, `xargs`, `find` exec-style, shell/interpreter, `eval`, `source`, decoder, and inert-data command forms
  pinned by tests;
- inert file viewers and searches, plus the documented `safo gemini` wrapper forms, pinned by positive command
  grammars. `pytest` and `make` are execution sinks or, until modeled, unmodeled carriers; they are not inert data
  commands. `git` and `gh` are admitted only through allowlists of subcommands and options proved not to invoke hooks,
  aliases, external commands, extensions, pagers, helpers, or callbacks. Every other `git` or `gh` form is unmodeled.

Everything else is unreadable only when a possible decoder source is present. This is a deliberately smaller language
than Bash or POSIX shell. Its benefit is a narrow review surface, no new dependency, and explicit flow semantics. Its
cost is owning a security parser and maintaining parity fixtures for every accepted construct.

### B. Vetted third-party shell parser

Use a parser to produce a syntax tree, then apply the same project-owned flow graph and command semantics. No candidate
parser is named in this repository's docs or tests, so the candidate is to be researched. Inventing a dependency name
would bypass the required evidence.

Before installation, this project's supply-chain rules require inspection of every executable and instruction file,
an adversarial review on the approved cyber tier, a recorded verdict pinned to the exact version or commit, exact
dependency hashes, and a hold of at least seven days after release before merge. Updates repeat the inspection. A full
shell parser reduces syntax work but does not solve command semantics, expansion values, or flow. It also adds a larger
supply-chain and differential-testing surface.

### C. Execution-free structural normalization by a real shell

Use `bash -n` and `dash -n` for syntax acceptance, then ask a real shell for expanded words without running anything.
The syntax half is useful as an oracle in tests, but the expansion half is not a safe architecture. `-n` checks syntax;
it does not provide a complete expanded-word stream. Shell word expansion can perform command substitution, process
substitution, parameter side effects, file reads, pathname enumeration, and startup behavior. There is no general dry
run that preserves the runner's exact semantics while guaranteeing that none of those actions occur. A sandbox would
reduce impact but would still execute attacker-selected shell semantics and introduce a second environment to match.

Use real shells only as differential test oracles over generated, harmless fixtures. Do not use them in the guard.

### Decision table

| Property | Restricted grammar | Third-party parser | Real-shell normalization |
| --- | --- | --- | --- |
| No submitted command execution | Yes | Yes, if parser is pure | No general guarantee |
| Fail closed outside understood syntax | Direct | Direct after AST validation | Syntax only |
| Bounded work under project control | Yes | Partly | Harder across processes |
| Preserve allow-tests | Explicit subset | Likely, still needs semantics | Expansion may add effects |
| Match Bash and Dash on accepted subset | Differentially testable | Differentially testable | Native, but unsafe to obtain |
| New supply-chain surface | None | High | Shell binaries already present |
| Command-specific execution features | Project-owned | Project-owned | Still project-owned |
| Maintenance cost | Medium, focused | Medium plus dependency review | High and unsafe |

### Recommendation

Choose A. Keep the accepted language small, define flows rather than suspicious co-occurrence, and deny a possible
decode path when any required edge is outside that language. Reconsider B only after measurement shows the accepted
subset is too narrow and a candidate passes the project's inspection and cooldown gates. Reject C for enforcement.

## Measurement plan

The existing guard log cannot supply or reconcile a replay corpus. Each `log_record` row contains `ts` (formatted to
whole seconds), `decision`, `mode`, `model`, `local_reachable`, `local_step`, `na`, `rules`, `health`, and `diagnostic`;
`check_ms` is present only for a shell check that did not finish. It contains no command text, tool or event kind,
session ID, or correlation key. The 2026-11-28 aggregate baseline of 7,888 dispatches, 592 denies, and 473 warns remains
useful only as an operational count, not as replay coverage.

Stage 0 changes no rule. The implementation is off by default and enabled only by an explicit `guard_capture.enabled`
setting in the user's strict SAFO configuration. After the guard fixes its answer, a bounded, fail-open recorder stores
the shell command after the existing private-data and credential detectors have redacted every exact hit, together with
the verdict and a generated stable record ID, in owner-only local JSONL. If scanning fails, times out, leaves a finding
whose exact span is unavailable, or receives more than 64 KiB, the record contains no text. The configured byte cap
rotates the oldest files first and retention is enforced at each write; `safo hooks capture-status` prints counts and
sizes only and `capture-wipe` removes the corpus. Refuse symlinks and special files. Retain capture and working copies
only through changed-answer review and delete them after the owner records the decision. Captured text never enters a
public log, issue, commit, artifact or report. Without owner opt-in, Stage 0 does not capture and measurement does not
advance.

For each replayable shell command, run three classifiers offline with no network and no command execution:

1. the final closed-branch rule at commit `6b4e33de7241cb9c35a84d85405b634cd2182f93`;
2. the current `main` rule at the exact commit checked out for measurement, recorded in the measurement report;
3. the proposed flow rule at its immutable build ID, recorded in the measurement report.

Report, for each classifier, total, allow, deny, unreadable, timed out, and not replayable. Report pairwise changed-answer
counts and write a local changed-list containing every changed command, old answer, new answer, and fixed reason class.
The owner reviews every row of that changed-list before enforcement advances. The claim "no false positives on existing
allow-tests" passes only when all allow-tests stay allowed and the owner accepts every real-corpus change.

The corpus and changed-list may contain private data. Keep raw text in an owner-only local directory, refuse symlinks
and special files, cap record and corpus sizes, and delete the working copy after the owner records the decision. Only
aggregate counts, anonymized syntax shapes, reason classes, classifier commits, and dates may be published. Anonymized
shapes replace word values and paths by typed placeholders while preserving operators, quoting class, and flow edges.

## Adversarial test strategy

### Differential grammar test

Generate commands from the accepted grammar, with bounded depth and length. For every modeled construct, compare the
guard's tokens, final static words, redirections, command positions, and flow edges against harmless observations from
both `dash` and `bash` in isolated temporary directories. Fixtures print quoted argument vectors and fixed byte markers;
they do not contain protected data, network access, or executable decoded payloads. A construct enters the accepted
subset only when both shells agree or the grammar explicitly limits it to one named shell.

### Regression fixtures

Keep one revert-proved fixture per reading-difference class listed above. Revert the responsible fix or model rule and
show that its fixture fails, then restore it and show that it passes. Also keep the existing allow-tests as one named
gate and add disconnected source-and-sink cases that must remain allowed. Add fixtures for `python -c`, `perl -e`,
`ruby -e`, `node -e`, and `php -r`: output flowing to an execution carrier must be an unmodeled denial even when the
program text's decode operation is outside the guard's language, while a disconnected sink remains allowed.

### Fuzz budget

- Per targeted run: 10,000 generated cases per shell, maximum 4 KiB each, depth 6, 64 words, 32 graph nodes, and 30
  seconds total per shell.
- Per CI run: a fixed seed corpus of 2,000 cases per shell within 15 seconds total.
- Nightly or pre-release: 100,000 cases per shell, ten recorded seeds, maximum 10 minutes.
- The classifier keeps its existing input deadline and adds hard token, nesting, node, and edge caps. Crossing any cap
  with a possible source is an unreadable deny.

Save only minimized neutral fixtures and seeds. Do not save generated private input.

### First targets for the next adversarial review

Attack the boundary between inert quoted data and an option that enables execution first. Then attack file identity
across write, permission change, source, and direct execution; command and process substitution in command position;
dynamic decoder configuration; and every unreadable fallback or early return. The review must seek one case where the
flow model and each real shell disagree before expanding the sink or decoder lists.

## Staged plan and rollback

| Stage | Size | Work | Exit gate | Rollback |
| --- | --- | --- | --- | --- |
| 0. Opt-in capture and measure | S | With owner opt-in, capture command text, verdict, and stable ID locally; replay the immutable old, main, and prototype builds | Capture stays within its caps; report records all three identifiers; owner reviews every changed answer | Delete raw capture and working copies; no guard change exists |
| 1. Parser and graph behind a test-only entry | M | Implement the restricted grammar, graph types, caps, and stable reasons | Existing allow-tests, reading fixtures, and differential fixed seeds pass | Remove the test-only entry and new fixtures |
| 2. Shadow classification | M | Compute the flow answer beside the current answer, log only aggregate reason counters | Soak meets the owner-approved change budget with no private text logged | Disable the shadow call; current rule remains authoritative |
| 3. Warn-only comparison | S | Surface a fixed warning for changed flow denials while current enforcement remains authoritative | Owner accepts all new warnings from a bounded soak | Remove the warning path |
| 4. Enforce | M | Make the flow result authoritative with the old classifier available as a feature rollback for one release | Targeted, differential, privacy, and full CI gates pass; adversarial review is clean | Switch the feature flag to the prior rule and preserve counters |
| 5. Remove old rule | S | After one release and reviewed telemetry, delete the compatibility path | No rollback use or unexplained changed answers during the window | Revert this isolated removal commit |

No stage installs a dependency. If Stage 0 shows the subset cannot cover ordinary commands, stop and research B before
Stage 1. This design belongs in the portable edition as a configurable parser and flow policy, with no SAFO-specific
paths, accounts, boards, decoder lists, or shell inventory hard-coded there. The port decision and its measurement gate
are recorded in the [`Port as configurable` ledger row](port-ledger.md#port-as-configurable-issue-filed-port-not-complete).

## Open questions for the owner

1. Should the first enforcement target Bash calls only, or both Bash and POSIX `sh`? Recommendation: model the POSIX
   intersection first and add Bash-only constructs only when the event names Bash.
2. What changed-answer budget permits Stage 2 to advance? Recommendation: zero unexplained allows and zero
   owner-rejected denies; do not use a percentage to hide a rare bad change.
3. How long should shadow mode soak? Recommendation: at least 1,000 replayable shell commands and seven days, whichever
   is later.
4. May the local corpus builder read harness transcripts to recover commands the metadata-only guard log omits?
   Recommendation: yes, locally only, with owner-only permissions and deletion after review.
5. When should a third-party parser be researched? Recommendation: only if Stage 0 finds that more than 5 percent of
   ordinary replayable commands are unreadable under the proposed subset.
