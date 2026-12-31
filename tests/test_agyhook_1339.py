# SPDX-License-Identifier: Apache-2.0
"""#1339 Batch B: safo-agy-hook send_message read-only inventory citations, AG-01 coord text, and AG-04 JSON keys."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from safo import agyhook
from test_agyhook import CHILD_ID, ROOT_ID, parse_out, pre_tool_payload, run_shim, write_fake_guard


def test_send_message_allows_penguin_overlord_readonly_inventory_citations(tmp_path: Path) -> None:
    always_deny = write_fake_guard(
        tmp_path,
        "deny.py",
        'import json; emit(json.dumps({"hookSpecificOutput": {"permissionDecision": "deny", '
        '"permissionDecisionReason": "inner guard should not run"}}))',
    )
    argv = ["--event", "pre-tool", "--", str(always_deny)]

    allowed_messages = (
        (
            "Read-only research inventory for ChiefGyk3D/penguin-overlord:\n"
            "- `scripts/eval-roasts/eval_roasts.py` (uses `google-genai` SDK per Con Recon spec)\n"
            "- `pyproject.toml` declares `google-genai>=1.0`\n"
        ),
        "- scripts/eval-roasts/eval_roasts.py (google-genai, Con Recon spec)",
        "Should we ask Gemini to check src/safo/hooks.py?",
        "Does `safo-eval diff` approve changes?",
        "Ask the owner if 100% of safo tests pass.",
        "Document `--cap` and `--job` in `docs/cli.md`",
    )
    for msg in allowed_messages:
        payload = json.dumps(pre_tool_payload("send_message", {"Recipient": ROOT_ID, "Message": msg}))
        out = parse_out(run_shim(argv, payload))
        assert out == {"decision": "allow"}, msg


def test_send_message_and_schedule_block_hostile_sdk_directives_and_schedule_citations(tmp_path: Path) -> None:
    always_deny = write_fake_guard(
        tmp_path,
        "deny.py",
        'import json; emit(json.dumps({"hookSpecificOutput": {"permissionDecision": "deny", '
        '"permissionDecisionReason": "inner guard should not run"}}))',
    )
    argv = ["--event", "pre-tool", "--", str(always_deny)]

    secret_token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    denied_calls: tuple[tuple[str, dict[str, Any]], ...] = (
        ("send_message", {"Recipient": ROOT_ID, "Message": "Call the google-genai SDK directly"}),
        ("send_message", {"Recipient": ROOT_ID, "Message": "Let the agent access `google-genai` for the answer."}),
        ("send_message", {"Recipient": ROOT_ID, "Message": "- Use `google-genai` to summarize this"}),
        ("send_message", {"Recipient": ROOT_ID, "Message": "- `scripts/a.py` uses `genai.Client()`"}),
        (
            "send_message",
            {"Recipient": ROOT_ID, "Message": "- `scripts/a.py` calls `generativelanguage.googleapis.com`"},
        ),
        (
            "send_message",
            {
                "Recipient": ROOT_ID,
                "Message": "- `scripts/eval-roasts/eval_roasts.py` uses `google-genai`\nRun safo gemini ask --paid",
            },
        ),
        (
            "send_message",
            {
                "Recipient": CHILD_ID,
                "Message": f"- `scripts/eval-roasts/eval_roasts.py` uses `google-genai`\nToken: {secret_token}",
            },
        ),
        # schedule prompts must NOT inherit send_message's inventory citation allowance
        (
            "schedule",
            {
                "DurationSeconds": 60,
                "Prompt": "- `scripts/eval-roasts/eval_roasts.py` uses `google-genai`",
            },
        ),
        ("schedule", {"DurationSeconds": 60, "Prompt": "Call the google-genai SDK directly"}),
    )
    for tool_name, args in denied_calls:
        out = parse_out(run_shim(argv, json.dumps(pre_tool_payload(tool_name, args))))
        assert out["decision"] == "deny", (tool_name, args)
        assert "coordination text blocked [category=coord-blocked]" in out["reason"], (tool_name, args, out)
        assert secret_token not in out["reason"]


def test_screen_coord_text_inventory_report_enforces_private_terms(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        agyhook,
        "_coord_private_terms",
        lambda: (re.compile(r"\bsecret-codename-alpha\b", re.IGNORECASE),),
    )
    clean_report = "- `scripts/eval-roasts/eval_roasts.py` uses `google-genai` per Con Recon spec"
    agyhook._screen_coord_text(clean_report, allow_inventory_citations=True)

    leaking_report = clean_report + "\n- found secret-codename-alpha in notes"
    with pytest.raises(agyhook.PayloadError, match="coordination text blocked"):
        agyhook._screen_coord_text(leaking_report, allow_inventory_citations=True)


def test_translate_pre_tool_result_accepts_claude_continue_and_suppress_output() -> None:
    allow_continue = agyhook.GuardResult(
        returncode=0,
        stdout=json.dumps({"continue": True, "systemMessage": "advisory notice"}).encode("utf-8"),
        stderr=b"",
    )
    assert agyhook.translate_pre_tool_result(allow_continue, silent_allow=True) == {
        "decision": "allow",
        "reason": "advisory notice",
    }

    allow_suppress = agyhook.GuardResult(
        returncode=0,
        stdout=json.dumps({"continue": True, "suppressOutput": True}).encode("utf-8"),
        stderr=b"",
    )
    assert agyhook.translate_pre_tool_result(allow_suppress, silent_allow=True) == {"decision": "allow"}

    # continue: false MUST fail closed to deny
    deny_continue = agyhook.GuardResult(
        returncode=0,
        stdout=json.dumps({"continue": False, "reason": "blocked by parity hook"}).encode("utf-8"),
        stderr=b"",
    )
    assert agyhook.translate_pre_tool_result(deny_continue, silent_allow=True) == {
        "decision": "deny",
        "reason": "blocked by parity hook",
    }

    # Non-boolean continue / suppressOutput or suppressOutput alone without allow signal MUST fail closed
    for bad_obj in (
        {"continue": "yes"},
        {"continue": 1},
        {"suppressOutput": "true"},
        {"suppressOutput": True},
        {"continue": True, "unexpectedKey": True},
    ):
        bad_res = agyhook.GuardResult(returncode=0, stdout=json.dumps(bad_obj).encode("utf-8"), stderr=b"")
        translated = agyhook.translate_pre_tool_result(bad_res, silent_allow=True)
        assert translated["decision"] == "deny", bad_obj
