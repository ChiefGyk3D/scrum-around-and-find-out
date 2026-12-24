# SPDX-License-Identifier: Apache-2.0
"""Guard behavior (#765): fork messaging, the project-name block, and research keyword boundaries."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from hooksdata import agents_file, dispatch, read_log, set_mode, set_probe
from safo import geminibrief
from safo.agentsfile import DEFAULT_RESEARCH_KEYWORDS, load_agents
from safo.errors import ConfigError
from safo.gemini import PaidOnlyThroughBroker
from safo.hooks import _phrase_in
from test_hooks import guard, read_after, reason

FIXTURE = (
    'llm-local --task issue-draft --project safo "$(cat facts.txt)" < /dev/null  (ask for at most 400 characters)\n'
)


def found(text: str) -> set[str]:
    return {rule for rule, _ in geminibrief.findings(text, PaidOnlyThroughBroker())}


@pytest.fixture
def agents(tmp_path: Path) -> Path:
    return agents_file(tmp_path / "agents.yaml")


# 1. unknown-model on a fork: still a deny, but the message says what to do
def test_a_fork_without_a_model_is_still_denied_and_the_message_says_why(_private_home: Path, agents: Path) -> None:
    set_probe(_private_home, agents=agents)
    set_mode(_private_home, "block")
    code, out, _ = guard(_private_home, agents, dispatch(model=None, subagent_type="fork"))
    assert code == 0 and json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"
    text = reason(out)
    assert "the model is not a known agent" in text
    assert "A model-less fork runs on the lead's model, which the guard cannot see" in text
    assert "a placeholder or an unrecognised model name is refused the same way" in text
    assert "Set model to sonnet or haiku in the Agent call" in text
    assert "not proof of approval" in text
    assert read_log(_private_home)[0]["rules"] == ["unknown-model"]


def test_an_unrecognised_explicit_model_gets_the_same_reason(_private_home: Path, agents: Path) -> None:
    set_probe(_private_home, agents=agents)
    set_mode(_private_home, "block")
    _, fork_out, _ = guard(_private_home, agents, dispatch(model=None, subagent_type="fork"))
    code, out, _ = guard(_private_home, agents, dispatch(model="gpt-5"))
    assert code == 0 and json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert reason(out) == reason(fork_out)
    assert "gpt-5" not in reason(out)
    assert read_log(_private_home)[-1]["rules"] == ["unknown-model"]


# 2. Brace-expansion construction of command words is a separate pre-existing hole tracked elsewhere.
@pytest.mark.parametrize("line", [FIXTURE])
@pytest.mark.parametrize("prefix", ["", "llm-local --project safo; ", "llm-local --project=safo; "])
def test_project_fixture_and_expansion_remain_blocked(line: str, prefix: str) -> None:
    assert found(prefix + line)


MUST_BLOCK = [
    'safo gemini ask "$(cat p)" --model m (ask)\n',
    'safo gemini ask --model m ; echo "$(cat p)"\n',
    "gem*ini ask safo $(cat p)\n",
    'X=ini; safo g${X}emini ask "$(cat p)"\n',
    'safo ask "$(cat p)" (ask)\n',
]


@pytest.mark.parametrize("line", MUST_BLOCK)
def test_lines_that_build_a_gemini_command_still_block(line: str) -> None:
    assert found(line), line


@pytest.mark.parametrize("line", MUST_BLOCK)
@pytest.mark.parametrize("project", ["--project safo", "--project=safo"])
def test_a_project_option_in_front_is_not_a_bypass(line: str, project: str) -> None:
    assert found(f"llm-local {project} " + line), line


def test_a_safo_after_project_does_not_hide_a_later_safo_command() -> None:
    assert found('llm-local --project safo ; safo gemini ask "$(cat p)"\n')


# 3. research keywords on word boundaries
def research(home: Path, agents: Path, prompt: str) -> list[str]:
    set_probe(home, reachable=False, agents=agents)
    payload = dispatch(prompt=prompt + "\nlocal-llm: n/a - code: implementation work", subagent_type="implementer")
    return list(read_after(home, agents, payload)["rules"])


def test_look_upstream_no_longer_fires_and_look_up_does(_private_home: Path, agents: Path) -> None:
    assert research(_private_home, agents, "Look upstream and rebase the branch.") == []
    assert research(_private_home, agents, "Look up the release date.") == ["research-route", "research-ladder"]


@pytest.mark.parametrize("phrase", DEFAULT_RESEARCH_KEYWORDS)
def test_every_phrase_still_fires_in_a_sentence(_private_home: Path, agents: Path, phrase: str) -> None:
    got = research(_private_home, agents, f"Please {phrase} the site today.")
    assert got == ["research-route", "research-ladder"], phrase


ORIGINAL = (
    "find what", "says about", "say about", "vendor page", "vendor's", "check against", "verify the claim",
    "verify what", "verify against", "verify that the vendor", "advisory", "press release", "official doc", "look up",
    "web search",
)  # fmt: skip
DERIVATIVES = ("find whatever", "verify whatever", "official document", "official documentation", "web searching")


def test_the_phrase_list_keeps_the_original_fifteen_and_the_derivatives() -> None:
    assert set(ORIGINAL) | set(DERIVATIVES) <= set(DEFAULT_RESEARCH_KEYWORDS)
    assert len(ORIGINAL) == 15


@pytest.mark.parametrize(
    "text",
    [
        "Please find whatever the vendor wrote.",
        "Please verify whatever they claim.",
        "Read the official documents.",
        "Read the official documentation.",
        "Do a web searching pass.",
    ],
)
def test_a_longer_word_the_old_substring_caught_still_fires(_private_home: Path, agents: Path, text: str) -> None:
    assert research(_private_home, agents, text) == ["research-route", "research-ladder"], text


def test_tool_names_alone_fire_nothing(_private_home: Path, agents: Path) -> None:
    assert research(_private_home, agents, "Use Hugo and Codex to build the page.") == []


@pytest.mark.parametrize("text", ["Look upstream.", "The goalook up", "bookkeeping about", "unsay about"])
def test_a_phrase_inside_a_longer_word_does_not_fire(_private_home: Path, agents: Path, text: str) -> None:
    assert research(_private_home, agents, text) == [], text


def plural(phrase: str) -> str:
    return phrase[:-1] + "ies" if phrase.endswith("y") else phrase + ("es" if phrase.endswith(("ch", "sh")) else "s")


@pytest.mark.parametrize("phrase", DEFAULT_RESEARCH_KEYWORDS)
def test_the_plural_of_every_phrase_still_fires(_private_home: Path, agents: Path, phrase: str) -> None:
    got = research(_private_home, agents, f"Please read the {plural(phrase)} today.")
    assert got == ["research-route", "research-ladder"], plural(phrase)


@pytest.mark.parametrize("phrase", ["", "   ", "\t"])
def test_empty_keyword_is_ignored_and_rejected(tmp_path: Path, phrase: str) -> None:
    assert not _phrase_in(phrase, "look up anything")
    path = agents_file(tmp_path / "bad.yaml", research={"intent_keywords": [phrase]})
    with pytest.raises(ConfigError, match=r"intent_keywords.*non-empty"):
        load_agents(path)


def test_unintended_e_suffix_does_not_fire(_private_home: Path, agents: Path) -> None:
    assert research(_private_home, agents, "Look upe the release date.") == []


def test_last_word_plural_and_phrase_punctuation() -> None:
    assert _phrase_in("press release", "press releases")
    assert _phrase_in("a+b", "a+bs")
    assert not _phrase_in("a+b", "aaab")
