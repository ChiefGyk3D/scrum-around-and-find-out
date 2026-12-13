# SPDX-License-Identifier: Apache-2.0
"""#1059: the two Agent-prompt call sites of the Gemini brief rules pass `prose=True`, and nothing else does.

The call sites are `check_dispatch` in safo.hooks (the dispatch verdict) and `gemini_reasons` in safo.modes.hooks (the
isolated check the guard runs when another rule fails). Both judge the text of an Agent prompt: the original
false-positive prose is allowed, a real command inside a brief is still blocked, and the default reading (what a
command gets) stays strict, so the flag is Agent-only.
"""

from __future__ import annotations

import datetime as dt
import io
import json
import time
from pathlib import Path

import pytest

from agentsdata import agents_with
from hooksdata import agents_file, dispatch, hooks, read_log
from safo import hooks as dispatch_hooks
from safo.context import LocalContext
from safo.geminibrief import GEMINI_MATERIAL, GEMINI_PAID, findings
from safo.hooks import check_dispatch
from safo.modes import hooks as hooks_mode

PROSE = "\n".join(
    [
        "issue: TEST-1",
        "local-llm: n/a - code work",
        "Read the secrets manager dev config, don't print $HOME; then run `wrangler secret put NAME` and "
        "`openssl rand -base64 48` on stdin, approve the pattern (`^[a-z]{2,3}$`) and the `$(date)` stamp, and "
        "finish with `doppler secrets set NAME > /dev/null` and `gh workflow run build.yml`.",
    ]
)
COMMANDS = [
    "issue: TEST-1\nlocal-llm: n/a - code work\n$BIN --paid --cap 1 job.md",
    "issue: TEST-1\nlocal-llm: n/a - code work\n$BIN a$'s'k",
    "issue: TEST-1\nlocal-llm: n/a - code work\n$BIN a${EMPTY}sk",
]
SENTENCE = "it's fine to approve $RUNNER here"  # a risk word and an expansion in a sentence


def _context() -> LocalContext:
    return LocalContext(io.StringIO(), {}, dt.datetime.now(dt.UTC))


def _reasons(prompt: str, monkeypatch: pytest.MonkeyPatch) -> str:
    """What the isolated Gemini check (`gemini_reasons`) says about an Agent prompt; the private terms are not read."""
    monkeypatch.setattr(hooks_mode, "private_terms_provider", lambda: ())
    return hooks_mode.gemini_reasons(_context(), {"prompt": prompt}, time.monotonic() + 5.0)


def _verdict_rules(prompt: str) -> tuple[str, ...]:
    return check_dispatch(agents_with(), {"model": "sonnet", "prompt": prompt}, False, None).rules


def test_the_dispatch_verdict_allows_the_false_positive_prose() -> None:
    rules = _verdict_rules(PROSE)
    assert GEMINI_PAID not in rules and GEMINI_MATERIAL not in rules


def test_the_isolated_check_allows_the_false_positive_prose(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _reasons(PROSE, monkeypatch) == ""


@pytest.mark.parametrize("brief", COMMANDS)
def test_the_dispatch_verdict_still_blocks_a_command_in_a_brief(brief: str) -> None:
    assert GEMINI_PAID in _verdict_rules(brief)


@pytest.mark.parametrize("brief", COMMANDS)
def test_the_isolated_check_still_blocks_a_command_in_a_brief(brief: str, monkeypatch: pytest.MonkeyPatch) -> None:
    assert "rule gemini-paid" in _reasons(brief, monkeypatch)


@pytest.mark.parametrize("brief", COMMANDS)
def test_the_real_hook_denies_a_command_in_a_brief(brief: str, _private_home: Path, tmp_path: Path) -> None:
    agents = agents_file(tmp_path / "agents.yaml")
    code, out, _ = hooks("guard", "--agents", str(agents), home=_private_home, stdin=dispatch(prompt=brief))
    assert code == 0
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert GEMINI_PAID in out


def test_the_real_hook_does_not_deny_the_false_positive_prose_for_gemini(_private_home: Path, tmp_path: Path) -> None:
    agents = agents_file(tmp_path / "agents.yaml")
    _, out, _ = hooks("guard", "--agents", str(agents), home=_private_home, stdin=dispatch(prompt=PROSE))
    assert GEMINI_PAID not in read_log(_private_home)[-1]["rules"]
    assert GEMINI_MATERIAL not in read_log(_private_home)[-1]["rules"]
    assert "gemini" not in out.lower()


def test_the_default_reading_stays_strict_so_the_flag_is_agent_only(monkeypatch: pytest.MonkeyPatch) -> None:
    """The same sentence is blocked by the default reading (a command's) and allowed at both Agent call sites."""
    assert GEMINI_PAID in {rule for rule, _ in findings(SENTENCE)}
    assert findings(SENTENCE, prose=True) == []
    assert GEMINI_PAID not in _verdict_rules("issue: TEST-1\n" + SENTENCE)
    assert _reasons(SENTENCE, monkeypatch) == ""


def test_dispatch_passes_prose_mode_to_gemini(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, object]] = []
    original = dispatch_hooks.findings

    def record(*args: object, **kwargs: object) -> list[tuple[str, str]]:
        calls.append(kwargs)
        return original(*args, **kwargs)

    monkeypatch.setattr(dispatch_hooks, "findings", record)
    _verdict_rules(SENTENCE)
    assert len(calls) == 1
    assert calls[0].get("prose") is True


def test_isolated_check_passes_prose_mode_to_gemini(monkeypatch: pytest.MonkeyPatch) -> None:
    from safo import geminibrief

    calls: list[dict[str, object]] = []
    original = geminibrief.findings

    def record(*args: object, **kwargs: object) -> list[tuple[str, str]]:
        calls.append(kwargs)
        return original(*args, **kwargs)

    monkeypatch.setattr(geminibrief, "findings", record)
    _reasons(SENTENCE, monkeypatch)
    assert len(calls) == 1
    assert calls[0].get("prose") is True
