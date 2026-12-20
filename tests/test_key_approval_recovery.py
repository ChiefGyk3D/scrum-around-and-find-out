# SPDX-License-Identifier: Apache-2.0
"""The recovery guide stays registered and its commands remain parseable."""

from __future__ import annotations

import re
import shlex
from pathlib import Path

from safo.cli import build_parser

ROOT = Path(__file__).resolve().parent.parent
PAGE = ROOT / "docs" / "key-approval-recovery.md"
QUOTE = "will also destroy all the U2F and FIDO2 credentials on the YubiKey, whether they are discoverable or not"
SOURCE = "https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-apps-fido.html"


def test_recovery_registered() -> None:
    assert PAGE.is_file()
    assert "key-approval-recovery.md" in (ROOT / "docs" / "_sidebar.md").read_text()
    assert "key-approval-recovery.md" in (ROOT / "docs" / "home.md").read_text()
    assert "/wiki/Key-approval-recovery" in (ROOT / "README.md").read_text()


def test_recovery_commands_parse() -> None:
    text = PAGE.read_text()
    commands = re.findall(r"(?m)^\s*(safo approve[^\n]*)$", text)
    assert len(commands) >= 10
    parser, _ = build_parser()
    for command in commands:
        parser.parse_args(shlex.split(command)[1:])


def test_recovery_vendor_quote_and_no_retry_number() -> None:
    text = PAGE.read_text()
    assert QUOTE in text and SOURCE in text and "vendor documentation, read 2026-12-09" in text
    assert "see the vendor's documentation for the retry count" in text
    assert not re.search(
        r"(?i)(?:\b\d+\b|\b(?:one|two|three|four|five|six|seven|eight|nine|ten)\b)"
        r"\s+(?:wrong\s+)?(?:PIN\s+)?(?:attempts|retries)",
        text,
    )


def test_recovery_identifies_effective_method_file() -> None:
    text = PAGE.read_text()
    assert "grep -n approval_method" in text
    assert "$HOME/.config/safo/agents.yaml" in text
    assert "$HOME/.config/safo/agents.local.yaml" in text
    assert "SAFO_AGENTS_LOCAL" in text and "SAFO_AGENTS" in text


def test_setup_rehearsal_uses_isolated_home() -> None:
    for name in ("key-approval-apply.md", "key-approval.md", "usage.md", "wiki-key-management.md"):
        text = (ROOT / "docs" / name).read_text()
        checklist = text.split("Rehearsal checklist:", 1)[1].split("\n\n", 2)[1]
        assert "isolated HOME" in checklist
        assert "safo approve method key --file /path/to/agents.yaml" in checklist
        assert "guard's own configuration" in checklist
        assert "unverified" in checklist
