# SPDX-License-Identifier: Apache-2.0
"""Antigravity PreToolUse classification for Basic Memory MCP calls."""

import pytest

from safo.envelope import Action
from safo.envelope_adapters.antigravity import action


def _pre_tool(**call: object) -> Action:
    return action({"hookEventName": "PreToolUse", "cwd": "/workspace", "toolCall": call})


@pytest.mark.parametrize(
    "tool",
    [
        "read_note",
        "search_notes",
        "recent_activity",
        "list_directory",
        "list_memory_projects",
        "build_context",
        "bm_project_list",
        "bm_list",
        "bm_read",
        "bm_search",
        "bm_recent",
        "bm_context",
        "read_content",
        "view_note",
    ],
)
def test_basic_memory_read(tool: str) -> None:
    expected = Action(event="pre_action", kind="read_only", cwd="/workspace")
    assert _pre_tool(name=f"mcp__basic-memory__{tool}") == expected
    assert _pre_tool(mcp_server="basic-memory", mcp_tool=tool) == expected


@pytest.mark.parametrize(
    "tool",
    [
        "bm_write",
        "bm_edit",
        "bm_move",
        "bm_delete",
        "bm_canvas",
        "canvas",
        "write_note",
        "edit_note",
        "move_note",
        "delete_note",
        "sync_changes",
    ],
)
def test_basic_memory_write(tool: str) -> None:
    args = {"folder": "notes", "path": "a", "identifier": "b", "file_path": "c", "destination_path": "d"}
    expected = Action(event="pre_action", kind="file_write", cwd="/workspace", paths=("a", "c", "b", "d", "notes"))
    assert _pre_tool(name=f"mcp__basic-memory__{tool}", args=args) == expected
    assert _pre_tool(mcp_server="basic-memory", mcp_tool=tool, args=args) == expected
    without_paths = _pre_tool(name=f"mcp__basic-memory__{tool}")
    assert without_paths == Action(event="pre_action", kind="file_write", cwd="/workspace")


@pytest.mark.parametrize(
    "call",
    [
        {"name": "mcp__evil__exec"},
        {"name": "bm_list"},
        {"name": "mcp__evil__bm_list"},
        {"name": "mcp__basic-memory__bm_list_extra"},
        {"name": "mcp__evil__read_note"},
        {"name": "mcp__basic-memory__read_note_extra"},
        {"name": "mcp__basic-memory__exec"},
        {"mcp_server": "evil", "mcp_tool": "read_note"},
        {"mcp_server": "basic-memory", "mcp_tool": "exec"},
        {"mcp_server": "basic-memory", "mcp_tool": ["read_note"]},
        {"name": "mcp__evil__exec", "mcp_server": "basic-memory", "mcp_tool": "read_note"},
        {"name": None, "mcp_server": "basic-memory", "mcp_tool": "read_note"},
    ],
)
def test_unmapped_mcp_call_stays_unknown(call: dict[str, object]) -> None:
    assert _pre_tool(**call) == Action(event="pre_action", kind="unknown", cwd="/workspace")


def test_mutating_task_and_subagent_actions_are_not_read_only() -> None:
    assert _pre_tool(name="manage_task", args={"Action": "list"}) == Action(
        event="pre_action", kind="read_only", cwd="/workspace"
    )
    assert _pre_tool(name="manage_task", args={"Action": "status"}) == Action(
        event="pre_action", kind="read_only", cwd="/workspace"
    )
    assert _pre_tool(name="manage_task", args={"Action": "kill"}) == Action(
        event="pre_action", kind="unknown", cwd="/workspace"
    )
    assert _pre_tool(name="manage_subagents", args={"Action": "list"}) == Action(
        event="pre_action", kind="read_only", cwd="/workspace"
    )
    assert _pre_tool(name="manage_subagents", args={"Action": "kill"}) == Action(
        event="pre_action", kind="unknown", cwd="/workspace"
    )
    for tool in ("send_message", "define_subagent", "schedule"):
        assert _pre_tool(name=tool) == Action(event="pre_action", kind="unknown", cwd="/workspace")
