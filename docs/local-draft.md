# Local-first drafts and digests (`safo-draft`)

`safo-draft` makes the local model the easy path for text work (issue #482). It wraps `llm-local`, checks the draft in
code, and files with `gh` only after a yes. It is a wrapper, not a guard: nothing forces its use, and the dispatch guard
is untouched.

## Commands

```
safo-draft issue   --repo o/r --title T [--epic N] [--facts FILE] [--model M] [--post-without-review] [PROMPT]
safo-draft pr      --repo o/r --title T [--head B] [--base B] [--facts FILE] [--model M] [--post-without-review] [PROMPT]
safo-draft comment --repo o/r --number N [--facts FILE] [--model M] [--post-without-review] [PROMPT]
safo-draft digest ci-log [--model M] [FILE|-]
safo-draft digest board-drift [--model M] [FILE|-]
safo-draft --report
safo-draft --outcome ID fact-error
```

Example, as the lead would use it:

```
safo-draft issue --repo o/r --title "Fix the retry bound" --epic 445 "retry bound is off by one in wait-ci"
gh run view 123 --log-failed | safo-draft digest ci-log -
safo audit | safo-draft digest board-drift -
```

## What the checks do and do not guarantee

- **The private deny file is the guarantee for named private values.** Put your real callsign, grid, employer name and
  handles there, one per line, never in this repository. A value in that file is found in every draft or title, however
  it is spaced or decorated (see below).
- **The heuristics are defense in depth.** They catch the usual shapes (callsign, grid, address, hostname, serial,
  session link) and over-block on purpose; a shape that is not listed here is not caught.
- **Private values nobody told the tool about are not guaranteed.** A hostname without a private suffix, an address
  written in words, a name the deny file lacks: all pass.
- **Secrets and personal identifiers are refused by shape only.** The tool refuses what it can recognize (see
  "Secret, identifier and command shapes" below). Arbitrary names and free-form personal details cannot be recognized
  reliably, and a secret with no known shape passes. A human review of every draft stays mandatory: the confirmation
  prompt is the last check, not the detectors. `--yes` no longer skips it: only `--post-without-review`, meant for a trusted script, files without asking, and it logs a counts-only `unreviewed` event (one stderr line and an `unreviewed` marker in the local-share log row, no text).
- The checks run on the draft, not on what the model was sent: `--facts` and the prompt go to the local model only.

## Model selection

`safo-draft` uses the first nonempty value in each row, reading left to right.

| Command | Flag | Command-specific variable | Shared variable | Default |
| --- | --- | --- | --- | --- |
| `issue`, `pr`, `comment` | `--model` | `SAFO_DRAFT_MODEL` | `LLM_LOCAL_MODEL` | `gemma4:12b` |
| `digest ci-log`, `digest board-drift` | `--model` | `SAFO_DIGEST_MODEL` | `LLM_LOCAL_MODEL` | `qwen3.5:4b` |

The entire name must match `[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}` and cannot contain `..`.
An invalid selection exits with code 2. The [prompt size check](local-llm.md#prompt-truncation-guard) uses the selected model's context.

## What it does

- **Defaults.** In run4, `gemma4:12b` scored 0.78 on issue drafts and 0.89 on PR summaries against 0.51 and 0.27
  for `qwen3.5:4b`. Digests send only short grouped lines and run4 did not measure them.
  `safo-draft` calls `llm-local` with stdin from `/dev/null` because it hangs on an open stdin.
- **Checks before filing** (a failing draft is withheld, never printed, and never filed, even with `--post-without-review`; the output lists the failed rules only). The
  same checks run on the body and on `--title` (a title failure is named `title: ...`): no em dash (U+2014 and the
  look-alike dashes; the horizontal bar U+2015 is not blocked), no IPv4 or IPv6 address, no
  `.lan`/`.local`/`.internal` style hostname, no serial number (`serial`, `serial number`, `s/n`, `SN` followed by a
  value of 6 or more characters with a digit), no Claude web app session URL (with or without a scheme) or `Claude-Session:`
  trailer, no callsign or grid shape, no HTML, no unusual characters, and no private deny entry.
- **Unusual characters fail closed.** After Unicode NFKC normalization, a draft or title is refused when it holds a
  combining mark (categories Mn, Me), a format character (Cf: zero-width, bidi, variation selectors and tag characters
  such as U+E0041), a control character other than newline, carriage return and tab (Cc), a private-use, unassigned or
  surrogate character (Co, Cn, Cs), a line or paragraph separator, or any space other than the plain U+0020 (a
  non-breaking space is refused, and the raw text is checked for it because NFKC would fold it to a plain space).
  Ordinary letters and digits, punctuation, precomposed accented letters (`Caf` plus U+00E9) and symbol emoji
  (category So, such as the robot in the pull request footer) are fine. A letter plus a combining accent that NFKC
  composes (`e` plus U+0301) passes; one it cannot compose (`1` plus U+0301) is refused. An emoji written with a
  variation selector is refused.
- **Non-ASCII characters fail closed.** After NFKC the text is decomposed (NFKD) and combining marks are dropped,
  giving an ASCII skeleton. Every non-ASCII character must either reduce to printable ASCII (`Caf` plus U+00E9
  reduces to `Cafe`; a fullwidth letter is folded by NFKC) or be on a short allowlist: curly single and double quotes
  (U+2018 to U+201D), en dash U+2013, bullet U+2022, ellipsis U+2026, the multiplication sign U+00D7, arrows U+2190 to
  U+2193, and an explicit list of 45 pictographs (below). Nothing else outside ASCII passes: no emoji range, no
  name test. Every other code point, including every emoji not on the list, the ballot-x marks U+2715 to U+2718,
  U+00AE and U+00A9, is refused. The list: check mark U+2714, white heavy check mark U+2705, cross mark U+274C,
  warning sign U+26A0, rocket U+1F680, robot face U+1F916, eyes U+1F440, thumbs up U+1F44D, thumbs down U+1F44E,
  party popper U+1F389, wrench U+1F527, hammer U+1F528, bug U+1F41B, locked U+1F512, key U+1F511, fire U+1F525,
  sparkles U+2728, heavy exclamation mark U+2757, light bulb U+1F4A1, memo U+1F4DD, package U+1F4E6, books U+1F4DA,
  hourglass U+231B, stopwatch U+23F1, black right arrow U+27A1, up arrow U+2B06, down arrow U+2B07, clipboard
  U+1F4CB, pushpin U+1F4CC, magnifying glass U+1F50D, gear U+2699, shield U+1F6E1, thinking face U+1F914, waving hand
  U+1F44B, folded hands U+1F64F, clapping hands U+1F44F, red circle U+1F534, green circle U+1F7E2 and yellow circle
  U+1F7E1, white medium star U+2B50, heavy plus sign U+2795, direct hit U+1F3AF, bar chart U+1F4CA, police car
  light U+1F6A8 and test tube U+1F9EA. The link symbol U+1F517 is not on it (it is not on the owner list) and neither is
  hundred points U+1F4AF (it shows digits). Add a pictograph only with a test that its name has no letter or digit
  (the guard test caps the list at 45 and checks each name for DIGIT, LETTER, LATIN, KEYCAP, NUMBER, SQUARED,
  CIRCLED, NEGATIVE, PARENTHESIZED and INPUT SYMBOL). The multiplication sign U+00D7 and the cross mark count as
  the letter `x` for matching, and the three circles count as the letter `o` (they can read as one), in drafts and
  in deny values alike (`Acme` plus U+00D7 plus `Labs` matches a deny value `AcmeXLabs`). A person may read such a symbol either way, so
  matching checks both readings: the letter and the symbol dropped (the same text also matches `AcmeLabs`); a deny value
  that holds one is matched in both forms too. Characters that NFKC folds
  to ASCII (circled M, the trade mark sign) are kept as the letters they fold to. Anything else (Cyrillic, Greek,
  Armenian, Cherokee, Hangul jamo, dotless i, small capitals, modifier
  letters, letterlike symbols, operator lookalikes such as U+2208, currency signs such as the euro sign, other
  arrows) refuses the draft or title with "characters that cannot be reduced to ASCII (line N): remove emoji and other symbols, or use only the allowed
  pictographs listed in docs/local-draft.md"; the reason never holds the characters. Currency signs are refused on purpose: write `EUR` or `USD`. The variation selector U+FE0F is
  allowed only directly after an allowed pictograph (white heavy check mark plus U+FE0F); it is then removed before
  every check and the skeleton. Anywhere else (after a letter or digit, at the start, after a space, twice in a row,
  after a symbol not on the list) it is refused as "unusual or invisible characters (line N): remove them (a stray
  variation selector, zero-width or combining character)". A look-alike symbol (the multiplication sign, the cross mark, the red, green and yellow circles) that directly touches an ASCII letter or digit on either side (a variation selector after a pictograph is ignored) is refused: "a look-alike symbol touches a letter or digit (line N): write the letter or leave a space". Standing alone is fine: `done` plus a space and the cross mark, a list marker, a circle before a space or punctuation, `3 x 4` with spaces; for `3x4` write the letter. Every heuristic (callsign, grid, hostname, IP, serial, session URL and trailer, links, HTML) runs on four texts: the raw text, its canonical form, and the ASCII skeleton of the canonical form read two ways (look-alikes as `x` and `o`, and look-alikes dropped). The skeleton keeps every ASCII character, so spaces, dots and punctuation stay. Each reason is reported once by class. Work is bounded: a text over 20000 characters, or whose NFKC form is over 80000 characters (one character such as U+FDFA expands 18 times), is refused as "draft too long to check safely" before any scan. A draft that could not be fully checked (over a cap, or an over-long title) is withheld like a deny hit: the output says "draft withheld: it could not be fully checked" and lists only the fixed reasons, with no line numbers and no draft or title text. Before refusing, the deny match still runs on the bounded source text (its ASCII letters and digits, plus the skeleton only when it is within both caps), and a hit adds "matched private deny entry" with its label, also for the title and body read together. Deny matching and squashing use the skeleton, so a lookalike cannot slip a private value past the
  match. A deny value that holds such a character is a config error naming the line.
- **Markdown links and reference definitions are refused.** Inline links and images (`](` and `![`) and reference uses
  (`][`) fail with "markdown links are not allowed in drafts (line N): write the URL plainly.". Reference definitions are
  refused by a broad rule with no parsing, because the rendered text differs from the source the checks see. Split the
  text into paragraphs on blank lines and refuse a paragraph when it holds a `[` and, anywhere after the first `[`,
  the two characters `]:` (leading block markers need no special handling: the rule is already that broad).
  Also refused: a paragraph with an escaped bracket (backslash then `[` or `]`) and a later `]:`, whatever comes
  before it. The reason is "markdown reference definitions are not allowed in drafts: a `[` followed later by `]:` in the
  same paragraph (line N). Reword it, put the text in a code span without brackets, or split the paragraph; write
  URLs plainly." Only a plain substring search runs, so the scan is linear. Allowed: `- [x] done`, `[ ]`, `a[0]`, `see [1]` (no colon), and a `]:` in a
  paragraph with no earlier `[` (`ok]: fine`). Known over-blocks, accepted as the safe side: `the range is [0, 5]:
  inclusive`, `arr[0]: the first item`, and any paragraph that mixes a `[` with a later `]:` for another reason.
  Rewrite those without the colon right after the bracket. Bare URLs are scanned as written. The exact pull request
  footer line is exempt.
- **HTML is refused, not decoded.** A draft with an HTML tag, comment or declaration (`<` followed by a letter, `!`, `/`
  or `?`) or a character reference (`&name;`, `&#65;`, `&#x41;`, and the same without the semicolon when a word
  boundary follows) fails with "HTML is not allowed in drafts (line N): remove the angle-bracket text; write `{name}` instead of
  `<name>`; a pasted traceback with `<module>` must be rewritten without the angle brackets." `a < b` and `x<=y` pass. This also
  refuses `R&D` and `AT&T` (write "R and D"), and a URL query such as `?a=1&b=2`; use a plain link without the query.
  Nothing is decoded or stripped, which keeps the checking surface small.
- **Refusals name the line, never the text.** The link, reference definition, HTML, unusual character and
  unreducible character reasons end with or hold the 1-based line number of the first offence and a short fixed
  instruction. No text from the draft is ever printed in a reason, so a private value cannot leak through one. For a
  title and body checked together, line 1 is the title. A refusal is reported once: the same reason found in the body,
  the title and the join is listed with the body or title line number only; a deny value split across the title and
  body keeps its own combined reason. A deny hit still prints only `matched private deny entry #N`.
- **Render-equivalent text.** Every token check runs on the raw text and on its canonical form, and a hit on either
  blocks. The canonical form is NFKC with `*`, backtick, `~` and backslash removed (they vanish when Markdown renders,
  so `W1**AW**`, `box.**lan**`, `192.168.**1**.1` and `https://claude.**ai**/x` are read as what they spell). `_` and
  `-` are not removed.
- **The private deny file.** `SAFO_DRAFT_DENY_FILE` (default `~/.config/safo/draft-deny`) holds one value per line;
  blank lines and lines starting with `#` are ignored. A hash preceded by whitespace starts an inline comment, so
  `acme corp # my employer` is the value `acme corp`; a hash with no whitespace before it stays part of the value
  (`acme#corp`). The allow file takes the same inline comments. A deny value that squashes to a very common English
  word (`the`, `home`, `work`, `test`, `user`, `data`, and about 200 more, built in) prints a one-time stderr warning
  naming the line numbers, never the values, because it would block ordinary text. A comma separated `SAFO_DRAFT_DENY` still works and is matched
  the same way. Matching is exact on a squashed form: NFKC, lowercase, and every character that is not an ASCII letter
  or digit deleted, for the title, the body and the two read together, and for every deny value. So the value
  `Acme Corp` matches `Acme-Corp`, `Ac**me** Corp`, `A c m e C o r p`, `ACME corp` and a value split by a line break or
  by title and body. A value that squashes to fewer than 3 characters is a config error: the run stops before any
  call, naming the line number and never the value. The file must be a regular file (not a symlink, not a FIFO) owned
  by you and not group or world writable, else the run stops with that reason. A missing default file prints once to
  stderr `no private deny file configured: only heuristics are active` and the run continues; a missing file named by
  `SAFO_DRAFT_DENY_FILE` is an error (a typo must not switch the guarantee off). A deny file that exists but holds no entries (empty or only
  comments) is treated the same way: the default file prints once to stderr `deny file has no entries: only heuristics
  are active` and the run continues; an empty file named by `SAFO_DRAFT_DENY_FILE` is an error (exit 2). A reason reads
  `matched private deny entry #4` (the line number; `SAFO_DRAFT_DENY#2` for the second comma separated value) and never
  holds the value. When an entry matches, the draft itself is not printed (it would hold the value), and the metrics
  line never holds content.
- **Title and body together.** After the per-field checks the title and body are also checked joined by a newline and
  joined with nothing between them (raw and canonical), so a value split between them is caught. The reason reads
  `title and body combined: ...`.
- **IPv6.** A run of hex digits, colons and dots is tried as an address, also behind a label (`ipv6:`, `addr:`), with a
  `%zone`, before punctuation, and before trailing word characters (a link-local or documentation address followed by letters is still flagged). For each `::` in a run, the prefix up to and including it, and the prefix plus
  the hextets directly after it, are tried as separate candidates. Scope-likeness is decided per candidate, for the
  identifier right after that candidate's own `::`: it is held to the stricter rule (two or more hextets before the
  `::`) only when that character is a letter that is not a hex digit (a C++ scope name, for example), or when the word there
  holds an underscore and both sides are one or two hex characters (`a::b_c`). A scope-like `::` elsewhere in the same
  run does not hide a real address (a real address after a scope-like `::` is still flagged). Times and MAC addresses do not
  parse as addresses, and a prefix with fewer than two hextets before a trailing `::` (a bare link-local prefix, for example) is not flagged.
  Over-blocking is accepted: a name such as `Config::default` starts with hex characters after the `::` and is flagged
  as an address.
- **Callsign and grid heuristics, and the over-blocking tradeoff.** A callsign is flagged by shape (1-2 letters, one
  digit, 1-3 letters) in any case with no cue word needed: `N0CALL`-shaped tokens in upper or lower case, also with an SSID suffix of a hyphen and one
  or two digits. A 4-character grid square (two letters A-R, two digits) is flagged the same way,
  and so is the 6-character form (two more letters), and either form after `grid`, `locator` or `maidenhead`. A hyphen or
  underscore is a separator, not part of the token: a callsign shape joined to other words by hyphens or underscores, or inside a URL path, is blocked. Only ASCII letters and digits next to the shape keep it from
  matching, so a 40-hex commit hash is not flagged, and a whole UUID (8-4-4-4-12 hex) is masked first because its
  four-character groups (`a1bc`, `ab12`) have those shapes; a lone `a1bc` is flagged. Over-blocking is the safe side:
  a lowercase word such as `ab12`, `id01` or `a1b` is blocked and a human lists the legitimate ones in an allow list.
- **The allow list.** Only the owner placeholders `N0CALL`, `N0TST` and `FN31pr` are built in, exact and
  case-sensitive (the lowercase and the 4-character forms are blocked). Technical tokens with the shape, such as the Kubernetes and Kubernetes-lite short names and the usual `2`-in-the-middle abbreviations, are blocked by default. `contrib/draft-allow.example.txt` lists the usual ones: copy the lines you
  want into your own file and point `SAFO_DRAFT_ALLOW_FILE` at it (one per line or comma separated, any mix of commas and
  whitespace; blank lines and `#` comment lines are skipped; matching ignores case; the file follows the same ownership and permission rules as the deny file). `SAFO_DRAFT_ALLOW` takes the same, one per line or comma separated. Allow and deny files over 64 KB (65536 bytes)
  are refused.
- **Footers.** A pull request body must end with the robot-emoji line `Generated with [Claude Code](https://claude.com/claude-code)`
  (exact text in the checks); the wrapper appends it when the model left it out, and replaces a footer variant (a last
  line with "Generated with" and "Claude Code") rather than keeping it. An issue needs an `Epic:` or `Part of epic #N`
  line; `--epic N` adds it when missing.
- **Digests.** Failure lines (or audit drift lines) are normalized, grouped and counted in code. Only the grouped lines
  go to the model, for a five-line summary. With no failure lines the model is not called.
- **Busy queue.** Exit 75 from `llm-local` is retried (each call passes `--wait 60`), with 5 s and 10 s and 20 s
  backoff, four tries in all, then exit 75.
- **Size and timeouts.** The whole prompt is capped at 100000 encoded bytes (the kernel allows 131072 per argument). A
  larger input is refused before `llm-local` is called, exit 2, with a message saying it is a local input error and
  nothing was sent; it is not truncated. Model output over 20000 characters is refused as `draft too long to check safely` (exit 2, nothing filed). A title over 300 characters is refused as `title too long` (exit 2, before any model call, nothing filed; the message never echoes the title), and `check_draft` and `check_text` refuse over-long inputs themselves. `--facts` is decoded as UTF-8 with replacement. A timeout of `llm-local`
  (900 s) exits 11, with the line saying the VPN and the server were NOT verified. A timeout of `gh` (120 s) exits 11 and says the filing
  state is unknown: check with `gh` before retrying.
- **Unsafe model output.** Before any confirmation or GitHub call, drafts reject user or team `@mentions`, links and
  images outside the code-owned host allowlist, `javascript:` and `data:` destinations, shell fences, command
  substitutions and pipes to a shell, command lines (see below), secret and personal-identifier shapes, option-shaped
  leading text, control and bidirectional-override characters, and over-length text. Refusals withhold the draft and
  report only an `unsafe-*` rule code and count. Shell-shaped text
  (including a pipe into a path-qualified or wrapped shell such as `/bin/sh` or `sudo sh`) and bare `www.` links are
  refused under every option; there is no flag to allow them, and a malformed link destination counts as an unsafe
  link. A refusal lists only the `unsafe-*` codes, never a legacy check or a deny label. Mention exceptions are available only through the
  internal `check_draft(..., mention_allow=...)` API and default to none. GitHub bodies always use `--body-file -` and
  stdin, never a body argument. A prompt is required, and an interactive `y` (or the named `--post-without-review` flag) remains mandatory
  before a checked draft can be posted.
- **A refused draft is never printed.** Whichever rule refused it (the older private-value checks, a deny entry, the
  missing footer or epic line, or an `unsafe-*` rule), the terminal shows a one-line notice and the failed rule
  identifiers, never the draft, so a private value in rejected model output does not reach the terminal or a log. To see
  what the model wrote, rerun the call with a narrower prompt; the draft is not stored.

## Secret, identifier and command shapes

`src/safo/draftscan.py` holds conservative shape detectors. Each runs on the raw text and on normalized forms (HTML
entities decoded, NFKC, zero-width and other invisible characters removed, Markdown emphasis removed) and the highest
count is reported. A refusal names the rule and a count, never the matched text.

| Rule | What it recognizes |
| --- | --- |
| `unsafe-secret` | code-host, chat, payment and package tokens, cloud access key ids, signed web tokens, private key block markers, `Authorization` header text, a `bearer` or `basic` credential, and a long random-looking value assigned after a word such as key, token, secret, password or credential |
| `unsafe-national-id` | United States, Canadian, United Kingdom and Spanish identifier shapes, and a value after a cue such as `SSN` or `passport number` |
| `unsafe-phone` | telephone number shapes with separators, international `+` numbers, and digits after a cue such as `phone` or `mobile` |
| `unsafe-address` | a house number followed by a name and a street word or its abbreviation (`street`, `st`, `ave`, `rd`, `drive`, `dr`, `way`, ...) in any case, and `P.O. Box` numbers; a name made only of ordinary prose words (`2 tests in place`) is not read as a street |
| `unsafe-command` | shell command lines (below) |

These are limits, not guarantees. Arbitrary names, free-form personal details, an address written in words, a number
with no separators and no cue, and a secret with no known prefix or no assignment cue are not recognized. The detectors
refuse what they can recognize and nothing more; the human review step stays mandatory.

**Command lines: a best-effort, open-ended list.** The command detector is a list of shapes, not a shell parser that
knows every program, and it will never be complete: a command it does not know passes. The control is a human reading
every draft before it posts, which is why `--yes` no longer posts without an answer (see above).

Every line (and every inline code span, judged as a line of its own) is lexed once, the way a POSIX shell lexes it:
backslash-newline joins the two halves of a word with nothing between them, quotes and escapes are removed, and `;`,
`|`, `&`, `&&`, `||` and parentheses end a clause. A fenced-code marker line is skipped; the lines inside a fence are
judged like any other line. The line is refused when:

1. it holds a redirection of any form (`<`, `>`, `>>`, `<>`, `>|`, `>&`, `&>`, `n<&m`, `<<`, `<<<`, with or without
   spaces and a file descriptor), or a substitution (`$(`, `${`, `$'`, `$"`, a backtick outside an inline code span,
   `<(`, `>(`), whatever the words are;
2. the effective command word of any clause is a word a shell would rewrite before running it (a glob character, a
   tilde, a backslash, a variable or a brace), or
3. the effective command word of any clause names a command: a plain word that a table names (below), with something
   after it or after a wrapper. The effective command word is the first word after `NAME=value` prefixes, clause words
   (`if`, `then`, `do`, `!` and the rest) and wrappers with their options (`env`, `nice`, `timeout`, `time`, `sudo`).
   A capitalized table word needs a flag, a path, a file name or a quoted program after it (`Bash is the default shell`
   is prose, `Node -e 'x'` is not); `PowerShell`, `Pwsh`, `Cmd`, `Cscript` and `Wscript` are commands with any operand,
   in any case, with or without a Windows executable suffix.

A word that opens ordinary sentences (a short allowlist of function words, Markdown headings and review phrases),
a number, a price alone on a line (`$5`) and a `#123` reference are never the command word. The allowlist was meant to
be the only rule (refuse every other word), and was measured: a first word is unbounded in ordinary prose, and the
tests' own plain fixtures (`Short draft body.`) were 119 failures with it alone. A plain word that is in no table and no
list therefore passes: an unknown program written as a plain lowercase word with arguments is not recognized. That is
the stated limit of this detector; the human review step stays mandatory.

Over-blocking accepted on purpose: any redirection operator (a tag-shaped `<foo>bar` included; HTML is refused by its own rule as well), an inline code span that starts a clause or touches a word (`` `x` is new `` as a line, `a`b``), a backslash line read two ways (with the shell's escape rule and with the backslash kept), and so a comparison or an arrow (`a < b`, `x<=y`, `a>b`,
`Latency rose -> 5.0 seconds`, `x -> y`) is refused whether or not spaces surround it (write "less than", "to"); a
backtick or `$(` outside an inline code span; a line whose first word has a glob, tilde or `$`; a line of code inside a
fence that starts with a table word; a line of `[label]` followed by a parenthesized target that starts with the bracket; `Bash`, `Node` and the like
with a flag. Quotes are read like a shell reads them, so `The value is ">out".` and `The example is "ok; rm victim".`
pass, and an unclosed quote is read without the quote (it runs nothing). To reword, avoid the operator characters and
describe the command in prose.

Families covered (each table is best-effort):

- File, permission, network, privilege, service and editor commands, refused in any case with an argument (`rm`,
  `cp`, `mv`, `chmod`, `chown`, `curl`, `wget`, `ssh`, `sudo`, `systemctl`, `kill`, `tee`, `vim`, `del`, `Remove-Item`,
  and similar).
- Wrappers, unwrapped with their own options and operands, nested without a fixed depth: `env` (including `-u`, `-C`,
  `NAME=value` and `-S`), `nice`, `timeout`, `time`, `ionice`, `stdbuf`, `flock`, `taskset`, `chrt`, `exec`,
  `command`, `builtin`, `setsid`, `watch`, `strace`, `busybox`. A command word left after unwrapping counts even
  with no argument (`timeout 5 bash`, `env su`).
- Shells and evaluators, with an inline flag, a here-string or input redirection (`sh <<< 'x'`, `sh < file`), or any
  argument in lowercase: `bash`, `sh`, `zsh`, `dash`, `ksh`, `csh`, `tcsh`, `fish`, `ash`, `rc`, `es`, `nu`, `elvish`,
  `xonsh`, `yash`, and others; interpreters and one-line runtimes `python`, `perl`, `ruby`, `node`, `php`, `lua`,
  `pwsh`, `deno`, `bun`, `R`, `Rscript`, `julia`, `java`, `jshell`, `kotlin`, `scala`, `groovy`, `clojure`, `awk`,
  `gawk`, `tclsh` and similar; project and package runners `uv`, `uvx`, `pipenv`, `poetry`, `pdm`, `hatch`, `rye`,
  `npx`, `bunx`, `pnpm`, `yarn`, `npm`, `pip`, `cargo`, `conda`, `mvn`, `gradle`; and version-control and container
  tools `git`, `gh`, `docker`, `podman`, `kubectl`, `helm`, `terraform`.
- Redirections to a file after a command-shaped statement, and heredocs.

Words that are also common English (`find`, `make`, `go`, `install`, `git`, `python`, and similar) match when written in
lowercase, or in any case when a flag, path, variable, quote or inline-program flag follows. For a Unix shell or evaluator
family, a capitalized name matches only with such a trailer, so `Bash is the default shell` passes and `Bash 'x'`
does not. `PowerShell`, `Pwsh`, `Cmd`, `Cscript` and `Wscript` ignore case on their platforms, so a capitalized name
with any operand is a command:
`PowerShell Get-Process` is refused, and so is `PowerShell is supported`: no prose exemption exists for these names at the start of a line, because any operand could be a payload. Write "the PowerShell module" or put the name later in the sentence. A Windows executable suffix (`.exe`, `.com`, `.bat`, `.cmd`, in any
case) is dropped before the family lookup, so a shell name with such a suffix is the same family as the bare name.

Limits, stated plainly: a program missing from the tables (a new runner, a site-specific script, a function or alias, a
less common interpreter) passes; a command written mid-sentence after prose (`then run rm x`) passes; a sentence that
starts a line with a lowercase command word is refused (`find the cause`, `- make sure it runs`). A contraction (`don't`) is read as the word it spells. To reword, start the sentence with another word, or capitalize the first word
and leave out flags, paths and quotes.

## Link rules against GitHub's renderer

The link rules were first written from recalled cmark-gfm behavior, so they are checked against GitHub itself.
`scripts/gfm_differential.py` builds a corpus of 3510 synthetic cases (link forms, email forms, prefixes, contexts and
trailing marks; hosts only under the reserved example names: the `invalid` and `test` top-level names and the `com` example domain), renders them
through `gh api markdown` with mode `gfm` (36 requests of 100 cases, read-only, nothing but the synthetic text is sent),
and collects every URL-bearing attribute from the returned HTML. A case is a fail-open when GitHub produced a link or
image outside the allowlist and `check_draft` returned no reason; an over-block is a refusal where GitHub rendered no
link (informational: the rules over-block on purpose, for example every Markdown link, HTML tag and email address).

The live run is by hand only; CI never touches the network:

```
python scripts/gfm_differential.py            # render live, print the table and every fail-open (exit 1 on any)
python scripts/gfm_differential.py --write    # the same, then rewrite tests/data/gfm_differential.json
python scripts/gfm_differential.py --replay   # no network: the checked-in fixture against the current rules
```

`--replay` opens the fixture without following a symlink in any path component (it walks the path with directory descriptors) and without blocking on a FIFO, requires a regular file, and
refuses one larger than 8,000,000 bytes (the real fixture is about 956,000; the limit is eight times that) before reading it. It then validates the fixture (schema, corpus version, digest, the exact generated case ids and texts, the
renderer metadata, the request count and at least 200 cases where GitHub produced an outside link) and exits non-zero
for an empty, malformed or stale one. `--fixture PATH` is for replay only: `--write` refuses any path but the
repository fixture, refuses a symlink or a non-regular file, and replaces the file atomically from the same directory.

`tests/data/gfm_differential.json` holds GitHub's answer for every case with its date, the renderer headers
(`x-commonmarker-version`), the request count and the corpus version. `tests/test_gfm_differential.py` replays it
against the rules offline and checks that the generator and the fixture have the same case ids and text. Refresh the
fixture when GitHub's renderer changes (the replay and the live run disagree, or the commonmarker version moves), and
whenever the corpus changes: bump `CORPUS_VERSION`, run with `--write`, fix any fail-open in `localdraft.py` test-first,
and commit the fixture with the rule change.

## Link rules against GitHub's renderer

The link rules were first written from recalled cmark-gfm behavior, so they are checked against GitHub itself.
`scripts/gfm_differential.py` builds a corpus of 3510 synthetic cases (36 link forms times 60 prefixes, contexts and
trailing marks, plus 225 email address shapes times 6 contexts; hosts only under the reserved example names: the `invalid` and `test` top-level names and the `com` example domain), renders them
through `gh api markdown` with mode `gfm` (36 requests of 100 cases, read-only, nothing but the synthetic text is sent),
and collects every URL-bearing attribute from the returned HTML. A case is a fail-open when GitHub produced a link or
image outside the allowlist and `check_draft` returned no reason; an over-block is a refusal where GitHub rendered no
link (informational: the rules over-block on purpose, for example every Markdown link, HTML tag and email address).

Email addresses link by two grammars, both measured. A bare address goes through the autolink extension: letters,
digits and the marks `.+-_` before the `@`, then a dot-separated host that may even start with a dot. An address in
angle brackets goes through the wider cmark-gfm scanner: the local part may hold `.!#$%&'*+/=?^_`{|}~-` (also at the
end, which the bare grammar does not link) and a one-label host such as `<name@host>` is enough. The email rule covers
both. GitHub leaves as text a quoted local part, a non-ASCII local part, a bare local part that ends in a mark outside
`+-._`, a bare one-label host and a host that ends in a digit; the rule still refuses a host ending in a digit (an
over-block, accepted on purpose so a small mismatch cannot fail open). The differential run lets every `@name`
through the mention rule, so a gap in a link rule cannot hide behind it.

GitHub applies no length limit to an address: measured with local parts of 253 to 5000 characters, host labels of 63,
64 and 70 characters and a 3000-character host, bare and in angle brackets, every one linked. The rules therefore apply
no cap either (a security review found the first version stopped at 254 local-part characters).

The live run is by hand only; CI never touches the network:

```
python scripts/gfm_differential.py            # render live, print the table and every fail-open (exit 1 on any)
python scripts/gfm_differential.py --write    # the same, then rewrite tests/data/gfm_differential.json
python scripts/gfm_differential.py --replay   # no network: the checked-in fixture against the current rules
```

`tests/data/gfm_differential.json` holds GitHub's answer for every case with its date, the renderer headers
(`x-commonmarker-version`), the request count and the corpus version. `tests/test_gfm_differential.py` replays it
against the rules offline and checks that the generator and the fixture have the same case ids and text. Refresh the
fixture when GitHub's renderer changes (the replay and the live run disagree, or the commonmarker version moves), and
whenever the corpus changes: bump `CORPUS_VERSION`, run with `--write`, fix any fail-open in `localdraft.py` test-first,
and commit the fixture with the rule change.

## Metrics

Every call appends one JSON line to `~/.local/state/safo/local-share.jsonl` (`$XDG_STATE_HOME/safo/`):
`ts`, `subcommand`, `model`, `exit`, `chars_in`, `chars_out`, `call_id`, `project`, and for drafts (`issue`, `pr`,
`comment`) `outcome` and `outcome_recorded`. No content is stored: no prompt, draft, title or facts. An existing file
is set to mode 0600 and the state directory to 0700 on every write. A symlinked state directory, or one not owned by
you, is skipped: nothing is logged and nothing is chmodded. A symlinked log file is never written through.

- `call_id` is the id from the `llm-local: call id ID` line on stderr of the call that produced the text. After an exit
  75 retry it is the id of the attempt that succeeded. When the line is absent it is `none` and the run carries on.
- `project` is `owner/name` from `--repo`; for `digest` it comes from the `origin` remote of the current directory
  (`PWD`), else `none`.

## Outcomes

Each draft ends in one outcome, written to `llm-local --outcome ID VALUE` and into the row:

| outcome | when |
| --- | --- |
| `accepted` | filed with `gh` and the filed text equals the model output after the wrapper's own edits (the footer, the epic line) |
| `rewritten` | filed after you edited it (answer `e` at the prompt: it opens `$VISUAL` or `$EDITOR`, then the checks run again) |
| `discarded` | you declined, or a check refused the draft |
| `fact-error` | never automatic: `safo-draft --outcome ID fact-error` marks a filed draft later; it calls `llm-local --outcome` and appends a row |

The outcome is recorded after the filing, and it is best effort. If `llm-local --outcome` fails, or there is no call id,
the filing and the exit code are unchanged, stderr gets a one-line count note ("outcome not recorded (1 draft)") and the
row says `outcome_recorded: false`. A `gh` failure records no outcome (`none`). Nothing about the draft text is sent or
stored.

`safo-draft --report` prints calls and failures per ISO week, per subcommand. For drafts it adds, per week, the counts
and rates of accepted, rewritten, discarded, fact-error and none, the share whose outcome could not be recorded, and the
same counts per project. A `fact-error` mark replaces the earlier outcome of the same call id. Counts only.

## Exit codes

| code | meaning |
| --- | --- |
| 0 | done |
| 1 | refused: the draft or the title failed a check (never filed, even with `--post-without-review`) |
| 2 | usage error, invalid model name, missing tool, oversized input, or config file problem |
| 10 | declined: you answered no at the prompt |
| 11 | timeout: `llm-local` or `gh` (for `gh` the filing state is unknown) |
| 12 | unexpected internal error (a bug; the message names it) |
| 13 | `gh` failed when filing or commenting (nonzero exit; the message has gh's own code and text) |
| 75 | local queue still busy after the retries |

Any other code is the `llm-local` exit code passed through (3 when the server truncated the prompt, 4 when the prompt is over the model's cap; see [Local LLM](local-llm.md)), so a passed-through 10, 11, 12 or 13 is ambiguous: read the
message. A failing `gh` is always 13, never gh's own code. The table is also in `safo-draft --help`. Before this change a decline exited 1.
