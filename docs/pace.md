# safo-pace

`safo-pace` prints the weekly pace routing mode on one line. The mode says how fast the Claude weekly allowance is being
used against how much of the week has passed, and the module's `route` function turns the mode into an engine for each task class.
It is a separate console script, not a `safo` subcommand (see the README, "Standalone commands").

```sh
safo-pace                      # mode=lean pace=1.04x used=52 elapsed=50.1 age=120
safo-pace --json               # the same decision as one JSON object
safo-pace --no-state           # do not read or write the hysteresis state
safo-pace --cache PATH --state PATH
```

## What it reads

One local file, the usage cache the status line writes (`~/.cache/safo/claude-usage.json`): a list of `windows`, each
with a label, `used_percent`, `resets_at` and `captured_at`. It never touches the network and never reads anything else.
The file is read under the trust rule (the file is yours and not group- or world-writable, every directory above it is
yours or root's and not writable by others). A directory writable by its group is accepted only when the group is your
own private group with no other member and no other account using it as its primary group, the same rule as
`safo local report`. A missing, unreadable, refused, invalid, stale (over 30 minutes) or rolled-over cache gives the mode
`unknown` with the reason printed, never a guess.

| Reason | Meaning |
|---|---|
| `ok` | a fresh reading |
| `untrusted-path` | the trust check refused the cache (a symlink, another owner, a writable file, a directory shared with others) |
| `no-cache` | no file at the path |
| `too-large` | the file is over the size limit |
| `unreadable` | the file could not be read or parsed |
| `no-weekly-row`, `bad-field`, `used-out-of-range`, `captured-in-future`, `resets-too-far`, `rolled-over` | the file was read but its content is unusable |
| `stale` | the reading is over 30 minutes old and does not already show `shift` or higher |
| `stale-lower-bound` | the reading is over 30 minutes old, but its used percent alone already gives the mode shown |
| `error` | the reader itself failed |

Stale rule: inside one window the used percent only grows, so an old reading is a lower bound. Pace is computed from
the old used percent over the elapsed share of the week now; if that already gives `shift` or higher, the mode is
reported with `reason=stale-lower-bound`, and never lower than the saved mode. A stale low reading never relaxes anything: it stays `unknown` and the saved
hysteresis state is not touched by either case.

## The arithmetic

```text
elapsed_pct = 100 * (now - (resets_at - 7 days)) / 7 days      clamped to 0..100
pace        = used_percent / max(elapsed_pct, 5)               1.0 is exactly even
```

| Mode | Enter | Leave |
|---|---|---|
| `normal` | below the shift line | |
| `shift` | pace 0.90 or more | pace below 0.80 |
| `lean` | pace 1.00 or more | pace below 0.92 |
| `hard` | pace 1.30 or more, or 85 percent used | pace below 1.15 and used below 80 percent |
| `lockdown` | any window at 100 percent | no window at 100 percent |

A mode is entered at once and left one level at a time, and only on two readings at least ten minutes apart below the
leave line, so a reading that bounces around a line does not flip the mode. The small state file that remembers this is
`~/.local/state/safo/pace-mode.json` by default. In the first 5 percent of the week the mode is capped at `shift` unless 15 percent is
already used, so a spike in the first hours is not read as a trend.

## What the mode changes

The engines are `L` the local model, `X` the Codex general model, `D` the Codex security tier, `C` Claude and `S` a
script. For example, specified implementer work and second reviews go to `C` in `normal` and to `X` from `shift` up;
mechanical work moves to the local model in `hard` and to Codex in `lockdown`; design judgment stays on `C`; a merge
or CI wait is always a script. Security review is decided before the mode is looked at: it goes to the security tier in
every mode, and no pace can move it. An `unknown` mode routes like `lean`.

Use `class: live-host` only for work that needs network access, a live host, or a real install. Keep ordinary code work in its usual class. `live-host` routes to Claude (C) in every pace mode and never reaches the cyber tier.

## Exit codes and failure

The command always exits 0. A reader that fails must never block the caller, so any error prints
`mode=unknown pace=- used=- elapsed=- age=- reason=error` (or a JSON object with an `error` field with `--json`).

Code: `src/safo/pace.py`. Tests: `tests/test_pace.py`.

State updates use a bounded exclusive lock. If the lock is unavailable, the reader returns a decision without writing state.
