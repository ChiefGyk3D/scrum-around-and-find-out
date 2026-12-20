# SPDX-License-Identifier: Apache-2.0
"""The approval guide states the practical trust boundary."""

from pathlib import Path

import pytest


def test_key_approval_guidance_and_residual_risks() -> None:
    root = Path(__file__).resolve().parents[1]
    design = (root / "docs/key-approval.md").read_text()
    guide = (root / "docs/key-approval-apply.md").read_text()
    for text in (design, guide):
        assert "## Residual risks" in text
        for phrase in (
            "same-user attacker",
            "gated-agent definitions",
            "file ownership",
            "root-owned policy source",
            "same brief",
            "digest prefix",
            "denial message",
            "Software keys are refused",
        ):
            assert phrase in text
    assert "approval_method: key" in guide
    assert "approval_method: token" in guide
    assert "token pass is the weaker method" in guide
    assert "enrolled and tested" in guide
    assert "forged token" in design


def test_askpass_documentation_states_current_boundary() -> None:
    root = Path(__file__).resolve().parents[1]
    design = (root / "docs/key-approval.md").read_text()
    guide = (root / "docs/key-approval-apply.md").read_text()
    assert "default uses a controlling terminal" in design
    assert "zenity then kdialog" in design
    assert "owner's own command" in design
    assert "`--no-gui` to require terminal prompts" in guide


def test_graphical_flags_and_failures_match_implementation() -> None:
    from safo.modes import approve

    root = Path(__file__).resolve().parents[1]
    guide = (root / "docs/key-approval-apply.md").read_text()
    source = (root / "src/safo/modes/approve.py").read_text()
    for flag in ("--gui", "--no-gui"):
        assert f'"{flag}"' in source
        assert f"`{flag}`" in guide
    for message in (
        approve._HELPER_ERROR,
        approve._BACKEND_ERROR,
        approve._DISPLAY_ERROR,
        approve._TERMINAL_ERROR,
        approve._FLAGS_ERROR,
        "SAFO askpass failed.",
    ):
        assert message in guide
    assert '"SAFO askpass failed.\\n"' in (root / "src/safo/askpass.py").read_text()


def test_askpass_changelog_entries_are_unreleased() -> None:
    root = Path(__file__).resolve().parents[1]
    text = (root / "CHANGELOG.md").read_text()
    unreleased = text.split("## Unreleased\n", 1)[1].split("\n## ", 1)[0]
    for entry in (
        "Document the standalone prompt helper and its current approval integration boundary.",
        "Force terminal signing prompts when a controlling terminal is available; force the dialog otherwise.",
        "Key approval selects terminal or dialog signing prompts according to the GUI flags.",
        "Add a standalone hidden-input askpass dialog helper for future key approval integration.",
    ):
        assert text.count(entry) == 1
        assert entry in unreleased


def test_key_management_examples_parse() -> None:
    import re
    import shlex

    from safo.cli import build_parser

    root = Path(__file__).resolve().parents[1]
    text = (root / "docs/wiki-key-management.md").read_text()
    commands = re.findall(r"^safo approve keys .+$", text, re.MULTILINE)
    assert commands
    parser, _ = build_parser()
    for command in commands:
        parser.parse_args(shlex.split(command)[1:])
    assert {shlex.split(command)[3] for command in commands} == {"list", "add", "revoke", "remove"}


def test_key_management_trust_path_rule_is_documented() -> None:
    root = Path(__file__).resolve().parents[1]
    for name in ("key-approval.md", "key-approval-apply.md"):
        text = (root / "docs" / name).read_text()
        for phrase in (
            "every component from the filesystem root to the trust directory",
            "stricter than the verifier's own trust-path rule",
            "without sudo",
            "message names the component",
            "digest of the copy against the digest of the roster",
            "random name",
        ):
            assert phrase in text


def test_supported_platform_tables() -> None:
    import datetime
    import re

    root = Path(__file__).resolve().parents[1]
    platforms = (
        "Linux desktop with a terminal",
        "Linux desktop dialog with `--gui`",
        "Linux without a display",
        "macOS terminal",
        "macOS dialog",
        "Windows",
    )
    for path in (root / "docs/key-approval.md",):
        text = path.read_text()
        section = text.split("## Supported platforms\n", 1)[1].split("\n## ", 1)[0]
        rows = [line for line in section.splitlines() if line.startswith("| ")]
        cells = [[cell.strip() for cell in row.strip("|").split("|")] for row in rows]
        assert cells[0] == [
            "Platform",
            "Passphrase and PIN prompt",
            "Confirmation and reason",
            "Status",
            "How verified",
        ]
        assert len(cells) == 8
        assert tuple(row[0] for row in cells[2:]) == platforms
        for index, row in enumerate(cells[2:]):
            assert len(row) == 5
            status = row[3]
            if index == 0:
                assert status == "verified 2026-12-08, OpenSSH_10.6p2, hardware key, terminal prompts"
            else:
                assert status == "unverified"
            if status.startswith("verified"):
                assert re.search(r"\bOpenSSH_\d+\.\d+p\d+\b", status)
                date = re.search(r"\b\d{4}-\d{2}-\d{2}\b", status)
                assert date is not None
                datetime.date.fromisoformat(date.group())


def test_platform_checklist_safo_commands_parse() -> None:
    import shlex

    import pytest

    from safo.cli import build_parser

    text = (Path(__file__).resolve().parents[1] / "docs/key-approval.md").read_text()
    checklist = text.split("### How to verify a platform\n", 1)[1].split("\n## ", 1)[0]
    block = checklist.split("```sh\n", 1)[1].split("\n```", 1)[0]
    commands = [shlex.split(line) for line in block.splitlines() if line.startswith("safo ")]
    assert commands
    for command in commands:
        parser, _ = build_parser()
        if "--help" in command:
            with pytest.raises(SystemExit) as exc:
                parser.parse_args(command[1:])
            assert exc.value.code == 0
        else:
            parser.parse_args(command[1:])


def test_signing_diagnostic_and_pending_list_documented() -> None:
    root = Path(__file__).resolve().parents[1]
    usage = (root / "docs/usage.md").read_text()
    design = (root / "docs/key-approval.md").read_text()
    for text in (usage, design):
        assert "model, digest prefix and the time remaining" in text
        assert "FIDO_ERR_NO_CREDENTIALS" in text
        assert "catch-all" in text
        assert "`safo approve`" in text
    assert "key-approval.md#signing-failures" in usage


def test_guided_setup_commands_and_explanations() -> None:
    import re
    import shlex

    from safo.cli import build_parser
    from safo.modes.approve import SETUP_TERMINAL_GUIDE

    root = Path(__file__).resolve().parents[1]
    parser, _ = build_parser()
    for name in ("key-approval.md", "key-approval-apply.md", "usage.md", "wiki-key-management.md"):
        section = (root / "docs" / name).read_text().split("## Guided setup", 1)[1].split("## ", 1)[0]
        for command in re.findall(r"`(safo approve [^`]+)`|^(safo approve .+)$", section, re.MULTILINE):
            command = next(part for part in command if part)
            parser.parse_args(shlex.split(command.strip())[1:])
        for command, explanation in SETUP_TERMINAL_GUIDE:
            assert command in section
            assert explanation in section


def test_method_edit_safety_is_documented() -> None:
    text = (Path(__file__).resolve().parents[1] / "docs/key-approval.md").read_text()
    for phrase in ("digest immediately before replacement", "only if the live file still matches", "mode 0700"):
        assert phrase in text


def test_method_fallback_documented_and_commands_parse() -> None:
    import shlex

    from safo.cli import build_parser

    root = Path(__file__).resolve().parents[1]
    for name in ("usage.md", "wiki-key-management.md"):
        text = (root / "docs" / name).read_text()
        assert "safo approve method key --allow-unlocked-replace" in text
        assert "fails closed" in text
        assert "concurrent edit could be lost" in text
        parser, _ = build_parser()
        command = text.split("`safo approve method key --allow-unlocked-replace`", 1)
        assert len(command) == 2
        documented = text[len(command[0]) + 1 :].split("`", 1)[0]
        parser.parse_args(shlex.split(documented)[1:])
    assert "digest-verified backup" in (root / "docs/key-approval.md").read_text()


def test_cleanup_policy_floor_command_is_named() -> None:
    root = Path(__file__).resolve().parents[1]
    for path in ("docs/key-approval.md", "src/safo/modes/approve.py"):
        text = (root / path).read_text()
        assert "safo approve policy --floor key" in text
        assert "added by a later change" not in text


def _check_policy_floor_docs(root: Path) -> None:
    paths = [
        root / name
        for name in (
            "CHANGELOG.md",
            "docs/CHANGELOG.md",
            "docs/key-approval.md",
            "docs/key-approval-apply.md",
            "docs/usage.md",
        )
    ]
    paths.extend(sorted((root / "changelog.d").glob("*.md")))
    for path in paths:
        for line in path.read_text().splitlines():
            if "policy floor" in line.lower() or "policy transaction" in line.lower():
                assert "review-only" not in line.lower()
                assert "cannot be applied" not in line.lower()
                assert "applying it remains unavailable" not in line.lower()


def test_policy_floor_docs_do_not_claim_apply_unavailable() -> None:
    _check_policy_floor_docs(Path(__file__).resolve().parents[1])


@pytest.mark.parametrize("phrase", ["review-only", "cannot be applied", "applying it remains unavailable"])
def test_policy_floor_fragment_wording_guard(tmp_path: Path, phrase: str) -> None:
    for name in (
        "CHANGELOG.md",
        "docs/CHANGELOG.md",
        "docs/key-approval.md",
        "docs/key-approval-apply.md",
        "docs/usage.md",
    ):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("")
    fragments = tmp_path / "changelog.d"
    fragments.mkdir()
    (fragments / "995.added.md").write_text(f"The policy floor is {phrase}.\n")
    with pytest.raises(AssertionError):
        _check_policy_floor_docs(tmp_path)


def test_policy_floor_changelog_fragment_exists() -> None:
    root = Path(__file__).resolve().parents[1]
    text = (root / "changelog.d/995.added.md").read_text()
    assert "Offer the key policy floor during setup and report its status in doctor." in text
    assert "Require a fresh enrolled-key signing proof before installing the key policy floor (#973)." in text


def test_approval_broker_design_is_registered() -> None:
    root = Path(__file__).resolve().parents[1]
    design = (root / "docs/design/approval-broker.md").read_text()
    for heading in (
        "## 11. Route inventory and enforcement matrix",
        "## 12. Claims that need a prototype or live test",
    ):
        assert heading in design
    assert "safo-broker-approval-v1" in design
    for name in ("docs/home.md", "docs/_sidebar.md", "README.md", "docs/status.yml"):
        assert "Approval broker" in (root / name).read_text()


def test_broker_round_two_boundaries() -> None:
    text = (Path(__file__).resolve().parents[1] / "docs/design/approval-broker.md").read_text()
    for phrase in (
        "safo-broker-approval-v1",
        "PARTIAL GATE",
        "rollback replay without an external monotonic authority",
        "UNCLOSED High",
        "version 1 prohibits attachments",
        "UPDATE requests SET state = 'consumed' WHERE id = ? AND state = 'pending'",
        "same connection that submitted the request",
        "BEGIN IMMEDIATE",
        "safo-brokerctl recover --policy FILE --signature FILE",
        "mode 0620",
        "32 connections",
    ):
        assert phrase in text


def test_broker_round_three_boundaries() -> None:
    text = (Path(__file__).resolve().parents[1] / "docs/design/approval-broker.md").read_text()
    for phrase in (
        "client submits only a route identifier",
        "Redirects are not followed",
        "exactly one concurrent approver session",
        "UNCLOSED: responses are confidential only to the owner user id, not to a process or an initiating application",
        "route policy digest",
        "key identity is not inside the message",
    ):
        assert phrase in text
    for section in ("## 9. Scope and residual risks", "## 12. Claims that need a prototype or live test"):
        body = text.split(section, 1)[1].split("\n## ", 1)[0]
        assert "UNCLOSED: responses are confidential only to the owner user id" in body


def test_broker_round_four_protocol() -> None:
    text = (Path(__file__).resolve().parents[1] / "docs/design/approval-broker.md").read_text()
    for phrase in (
        "40 lines by 100 columns",
        "page i of N",
        "explicit keypress per page",
        "first 16 hex characters",
        "total byte length",
        "restarts from page 1",
        "200 pages",
        "not that the human read it",
        "immutable snapshot",
        "immediately before submission",
        "roster and revocation list digests",
        "keys sorted by UTF-16 code units",
        "rejects non-NFC input",
        "integers only",
        "no negative zero",
        "rejects anything non-canonical",
        "the signed approval record contains the SHA-256 digest of those stored bytes",
    ):
        assert phrase in text, phrase


def test_broker_canonical_json_profile_and_vectors() -> None:
    text = (Path(__file__).resolve().parents[1] / "docs/design/approval-broker.md").read_text()
    assert "RFC 8785 (JSON Canonicalization Scheme)" in text
    steps = (
        "1. Strict JSON parse",
        "2. Validate the decoded Unicode scalar values",
        "3. Re-serialize with the JCS encoder",
        "4. Require byte-for-byte equality",
    )
    positions = [text.index(step) for step in steps]
    assert positions == sorted(positions)
    vectors = text.split("Encoding test vectors below", 1)[1].split("\n\nThe approver", 1)[0]
    rows = [line for line in vectors.splitlines() if line.startswith("| `")]
    assert len(rows) >= 14


def test_broker_version_one_schema_is_documented() -> None:
    text = (Path(__file__).resolve().parents[1] / "docs/design/approval-broker.md").read_text()
    assert "Version 1 request schema" in text
    for key in (
        "version",
        "model",
        "route",
        "system",
        "messages",
        "tools",
        "attachments",
        "sampling",
        "output_max_tokens",
        "caller",
        "created",
        "expires",
    ):
        assert f"`{key}`" in text


def test_broker_unicode_profile_is_complete() -> None:
    text = (Path(__file__).resolve().parents[1] / "docs/design/approval-broker.md").read_text()
    for phrase in (
        "Cf, Zl, Zp, Cs, Co and Cn",
        "Zs other than U+0020",
        "Cc other than newline and tab",
        "U+00AD",
        "U+034F",
        "U+061C",
        "U+115F through U+1160",
        "U+17B4 through U+17B5",
        "U+180B through U+180F",
        "U+200B through U+200F",
        "U+202A through U+202E",
        "U+2060 through U+206F",
        "U+3164",
        "U+0FE00 through U+FE0F",
        "U+FEFF",
        "U+FFA0",
        "U+FFF0 through U+FFF8",
        "U+1BCA0 through U+1BCA3",
        "U+1D173 through U+1D17A",
        "U+E0000 through U+E0FFF",
        "without those characters",
    ):
        assert phrase in text


def test_paid_broker_boundary_and_changelog_fragment() -> None:
    root = Path(__file__).resolve().parents[1]
    design = (root / "docs/design/approval-broker.md").read_text()
    for phrase in (
        "### Relation to the existing paid-model broker",
        "contained by its own broker, outside this design",
        "its own acceptance checks pass",
        "separate packages, separate sockets, separate accounts",
        "approval broker's request schema only",
        "[live denial test](../gemini-broker.md",
    ):
        assert phrase in design
    fragment = root / "changelog.d/997.added.md"
    assert fragment.is_file()
    entry = fragment.read_text()
    assert entry.strip()
    assert len(entry.splitlines()) == 1
    assert entry.endswith("\n")
    assert "approval broker" in entry and "#993" in entry
    for path in (root / "CHANGELOG.md", root / "docs/CHANGELOG.md"):
        for line in path.read_text().splitlines():
            assert not ("approval broker" in line and "#993" in line)


def test_approval_broker_changelog_fragment_covers_issue() -> None:
    root = Path(__file__).resolve().parents[1]
    entry = (root / "changelog.d/999.added.md").read_text()
    assert len(entry.splitlines()) == 1
    for phrase in (
        "request validator",
        "socket server",
        "activation units",
        "reservation",
        "worker",
        "version 1 schema",
        "Unicode",
        "#996",
    ):
        assert phrase in entry
