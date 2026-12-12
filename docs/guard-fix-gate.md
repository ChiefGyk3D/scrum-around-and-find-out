# Guard-fix gate (#1019)

Guard fixes needed many review rounds because each fix was checked on neutral context. `tools/guard_fix_gate.py` holds
three rules in code, from a contracts file (`tools/guard_fix_gate.json`):

1. **Floor.** Each contract with a corpus counts its entries (`json-cases`, `jsonl` lines, or `files`) and fails below
   the pinned `floor`. A fix that adds a case also raises the floor in the same change.
2. **No silent shrink.** With `--base REF` the corpus may not have fewer entries than at the base, a floor may not be
   lowered, and a contract or its corpus may not be removed. Deleting a case and lowering the floor in one commit fails.
3. **Companion.** A change to a guard file must come with a change to a companion test, and to the corpus when the
   contract has one.

```
python tools/guard_fix_gate.py --config tools/guard_fix_gate.json --base origin/main   # CI: fetch-depth 0
python tools/guard_fix_gate.py --config tools/guard_fix_gate.json                      # floors only
```

Exit 0 pass, 1 a finding, 2 the gate could not run (bad config, unreadable base ref). Nothing unreadable passes.

## Sanitized replay fixture

`tests/data/rmguard_replay/proj-sanitized/session.jsonl` is a real-shaped session log (Bash tool_use events, a line that
is not JSON, a non-Bash tool) with the placeholder home `/home/dev`. `tests/test_rmguard_replay_fixture.py` runs
`tools/rmguard_replay.py` over it, so CI replays without the owner's `~/.claude/projects`. The same test refuses a fixture
holding a real home path, a token, a private key block, a non-placeholder address or a hostname, and proves that check
bites. To add a case: append a line with placeholders only, then raise the floor in `tests/test_rmguard_replay_fixture.py`
and `tools/guard_fix_gate.json`.

## Other repositories

`tools/guard_fix_gate.ai-shit.json` is the contracts file for the dotfiles repository (`claude/tools` guards, their
tests, and the stop-idle replay fixture, floor 16). It is verified against the live tree but is not wired into that
repository's CI from here; run it there with `--repo`. lead-text-guard has no corpus yet, only a companion test.
