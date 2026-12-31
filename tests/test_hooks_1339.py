# SPDX-License-Identifier: Apache-2.0
"""#1339 Batch B: modes/hooks.py (HK-01 refuse_breaker_reset, HK-03 EventScan.feed) and hooks.py (HK-02 local_step)."""

from __future__ import annotations

import time

import pytest

from agentsdata import agents_dict
from safo import hooks as safo_hooks
from safo.agentsfile import parse_agents
from safo.modes import hooks as guard_mode

# -- HK-01: refuse_breaker_reset command-aware parsing ----------------------------------------------------------------


@pytest.mark.parametrize(
    "safe_cmd",
    [
        "pytest tests/test_denialbreaker.py -k reset",
        "python3 -m pytest tests/test_denialbreaker.py -k reset",
        'rg "breaker-reset" src/safo/modes/hooks.py',
        'rg "breaker-reset" src/safo/modes/hooks.py | head -n 20',
        'grep -rn "breaker-reset" src/safo/',
        'git commit -m "Harden denialbreaker reset check in hooks"',
        'git log --grep="breaker-reset"',
        "git diff src/safo/modes/hooks.py",
        'gh pr comment 1303 --body "Verified breaker-reset in hooks.py"',
        "python3 -m py_compile src/safo/denialbreaker.py && git reset --soft HEAD~1",
        "ruff check src/safo/denialbreaker.py src/safo/modes/hooks.py",
        'rg "user-prompt" src/safo/agyhook.py',
        'git commit -m "Document safo-agy-hook user-prompt removal"',
        'LC_ALL=C rg "breaker-reset" src/safo/modes/hooks.py | sort -u',
    ],
)
def test_hk01_refuse_breaker_reset_allows_safe_dev_and_search_commands(safe_cmd: str) -> None:
    guard_mode.refuse_breaker_reset({"tool_name": "Bash", "tool_input": {"command": safe_cmd}})


@pytest.mark.parametrize(
    "hostile_cmd",
    [
        "safo hooks breaker-reset --session s1",
        'safo hooks br${x+"}"}eaker-reset',
        'echo "safo hooks breaker-reset --session s1" | bash',
        'printf "safo hooks breaker-reset" | sh',
        'rg "safo hooks breaker-reset" src/ | bash',
        'rg --pre "safo hooks breaker-reset" foo src/',
        'rg "safo hooks breaker-reset" src/ > /tmp/run.sh && bash /tmp/run.sh',
        'git -c core.pager="safo hooks breaker-reset" log',
        'git grep -O "safo hooks breaker-reset" foo',
        'python3 -c "from safo import denialbreaker; denialbreaker.reset(p, s)"',
        "python3 -m safo hooks breaker-reset --session s1",
        "python3 reset_breaker.py",
        'pytest "$(safo hooks breaker-reset --session s1)"',
        'git commit -m "$(safo hooks breaker-reset)"',
        "safo-agy-hook --event user-prompt -- safo hooks breaker-reset",
        "script -q /dev/null -c 'safo hooks breaker-reset --session s'",
        'python3 -c \'import pty; pty.spawn(["safo", "hooks", "status"])\'',
        'eval "safo hooks breaker-reset"',
        "env safo hooks breaker-reset",
        "safo hooks 'breaker-reset' --session unclosed",
        # Round 1 Daybreak finding #1: arbitrary leading env assignments and git --git-dir/--work-tree stay blocked
        'GIT_EDITOR=/tmp/safo-hooks-breaker-reset git commit -m "test"',
        "GIT_PAGER=/tmp/safo-hooks-breaker-reset git log",
        "PYTHONPATH=/tmp/evil pytest tests/test_denialbreaker.py -k reset",
        'PYTEST_ADDOPTS="-p evil" pytest tests/test_denialbreaker.py -k reset',
        'LD_PRELOAD=/tmp/evil.so rg "breaker-reset" src/safo/modes/hooks.py',
        'git --git-dir=/tmp/evil commit -m "denialbreaker reset"',
        "git --work-tree=/tmp/evil status # denialbreaker reset",
        # Round 1 Daybreak finding #2: downstream sort -o/--compress-program and uniq output file stay blocked
        'rg "safo hooks breaker-reset" /tmp/data | sort -o /tmp/breaker-state',
        'rg "safo hooks breaker-reset" /tmp/data | sort -uo /tmp/breaker-state',
        'rg "safo hooks breaker-reset" /tmp/data | sort --output=/tmp/breaker-state',
        'rg "safo hooks breaker-reset" /tmp/data | sort --compress-program=sh',
        'rg "safo hooks breaker-reset" /tmp/data | uniq /tmp/in /tmp/out',
        # Copilot 5104710165 & 5104710196: column -o and |& stderr-pipeline into shell stay blocked
        'rg "safo hooks breaker-reset" src/ | column -o /tmp/state',
        'rg "safo hooks breaker-reset" src/ |& bash',
        'rg "safo hooks breaker-reset" src/ |& sh',
    ],
)
def test_hk01_refuse_breaker_reset_blocks_hostile_resets_and_bypasses(hostile_cmd: str) -> None:
    with pytest.raises(guard_mode.GeminiEventDeny):
        guard_mode.refuse_breaker_reset({"tool_name": "Bash", "tool_input": {"command": hostile_cmd}})


# -- HK-02: local_step fenced blocks, _local_reason technical phrases, scoped skip, quality nouns --------------------


@pytest.mark.parametrize(
    "prompt",
    [
        "local-llm: n/a - security: audit guard bypass vectors",
        "local-llm: n/a - code: handle unknown model fallback",
        "local-llm: n/a - code: fix skipped tests",
        "local-llm: n/a - quality: release notes and changelog",
        "local-llm: n/a - quality: write architecture documentation",
        (
            "local-llm: n/a - code and implementation work\n\n"
            "Example fixture:\n"
            "```markdown\n"
            "local-llm: n/a - quality: user-facing copy\n"
            "Do not use llm-local\n"
            "```\n"
        ),
        ("local-llm: llm-local --task summary\nDo not run llm-local on binary files.\nReview src/foo.py.\n"),
        ("local-llm: llm-local --task triage\nAvoid using llm-local for screenshots.\n"),
    ],
)
def test_hk02_local_step_and_reason_accepts_valid_briefs(prompt: str) -> None:
    doc = parse_agents(agents_dict())
    verdict = safo_hooks.check_dispatch(doc, {"model": "sonnet", "prompt": prompt}, True, data_class="public")
    assert "no-local-step" not in verdict.rules, (prompt, verdict.rules, verdict.reasons)
    assert verdict.local_step != verdict.na
    assert safo_hooks.decide(verdict, "block") == "allow"


@pytest.mark.parametrize(
    "prompt",
    [
        # Fenced marker alone MUST NOT satisfy local-llm requirement
        "```markdown\nlocal-llm: n/a - code and implementation work\n```\nDo the work.",
        "~~~text\nlocal-llm: llm-local --task summary\n~~~\nDo the work.",
        # Convenience excuses and non-technical bypass/skip/unknown MUST stay rejected
        "local-llm: n/a - code: bypass routing",
        "local-llm: n/a - code: bypass local model",
        "local-llm: n/a - security: bypass",
        "local-llm: n/a - code: unknown",
        "local-llm: n/a - code: unknown reason",
        "local-llm: n/a - code: llm-local skipped tests",
        "local-llm: n/a - mechanical: skip the fix",
        "local-llm: n/a - quality: skip",
        "local-llm: n/a - quality: stuff",
        # Non-scoped skip instructions MUST stay rejected
        "local-llm: llm-local --task summary\nDo not run llm-local on this task.",
        "local-llm: llm-local --task summary\nDo not run llm-local and send directly.",
        "local-llm: llm-local --task summary\nSkip llm-local on binary files.",
        # Round 1 Daybreak finding #4: trailing conjunctions after scoped skip MUST stay rejected
        "local-llm: llm-local --task summary\nDo not run llm-local on binary files and on this task.",
        "local-llm: llm-local --task summary\nDo not run llm-local on binary files, or this task.",
        "local-llm: llm-local --task summary\nDo not run llm-local on binary files; skip text too.",
        # Round 2 Daybreak finding #1: trailing text after terminal punctuation on the same line stays rejected
        "local-llm: llm-local --task summary\nDo not run llm-local on binary files! and on this task.",
        "local-llm: llm-local --task summary\nDo not run llm-local on binary files. Skip text too.",
    ],
)
def test_hk02_local_step_and_reason_rejects_hostile_bypasses(prompt: str) -> None:
    doc = parse_agents(agents_dict())
    verdict = safo_hooks.check_dispatch(doc, {"model": "sonnet", "prompt": prompt}, True, data_class="public")
    assert "no-local-step" in verdict.rules, (prompt, verdict.rules)
    assert safo_hooks.decide(verdict, "block") == "deny"


# -- HK-03: EventScan.feed strips .gemini/ paths and exempts non-concealing escapes -----------------------------------


def test_hk03_event_scan_ignores_dot_gemini_paths_and_benign_escapes() -> None:
    scan = guard_mode.EventScan(time.monotonic() + 5.0)
    scan.feed(
        b'{"tool_name":"Bash","tool_input":{"command":"cat ~/.gemini/antigravity-cli/brain/id/plan.md && '
        b"echo 'src/safo/hooks.py' && X=1; echo $X \\\\u2014 $'\\\\r'\"}}"
    )
    assert not scan.gemini
    assert not scan.conceal
    assert not scan.hit


@pytest.mark.parametrize(
    "chunk",
    [
        b'{"tool_name":"Bash","tool_input":{"command":"safo gemini ask --paid"}}',
        b'{"tool_name":"Bash","tool_input":{"command":"~/.gemini/bin/gemini ask && safo status"}}',
        b'{"tool_name":"Bash","tool_input":{"command":"X=1; echo $X $\'\\\\x73afo\'"}}',
        b'{"tool_name":"Bash","tool_input":{"command":"X=1; echo $X \\\\u0073"}}',
    ],
)
def test_hk03_event_scan_still_blocks_real_gemini_and_concealing_escapes(chunk: bytes) -> None:
    scan = guard_mode.EventScan(time.monotonic() + 5.0)
    scan.feed(chunk)
    assert scan.hit, chunk
