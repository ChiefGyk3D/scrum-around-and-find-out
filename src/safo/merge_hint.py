# SPDX-License-Identifier: Apache-2.0
"""Fail-open advisory for direct merge commands."""

import contextlib
import json
import sys

from safo import bounded, leadwait, output


def main() -> int:
    with contextlib.suppress(Exception):
        event = bounded.loads(sys.stdin.read(bounded.MAX_BYTES + 1).encode("utf-8"))
        tool_input = event.get("tool_input") if isinstance(event, dict) else None
        command = tool_input.get("command") if isinstance(tool_input, dict) else None
        if (
            event.get("tool_name") == "Bash"
            and isinstance(command, str)
            and leadwait.GH_PR_MERGE in leadwait._scan(command).found
        ):
            message = (
                "Merge through safo-ship (head-pinned, waits for required checks) and read review "
                "threads with safo-threads; see docs/hooks.md."
            )
            output.write(
                sys.stdout,
                json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": message}}),
            )
    return 0


def run() -> None:
    raise SystemExit(main())


if __name__ == "__main__":
    run()
