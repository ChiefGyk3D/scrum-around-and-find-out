# SPDX-License-Identifier: Apache-2.0
"""The existing guard advises on executable merge commands."""

import json
import os
import subprocess
import sys
import unittest


class MergeHintTest(unittest.TestCase):
    def run_hook(self, command):
        event = json.dumps({"tool_name": "Bash", "tool_input": {"command": command}})
        result = subprocess.run(
            [sys.executable, "-m", "safo.guard"], input=event, text=True,
            capture_output=True, env=os.environ.copy(), timeout=10, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_executed_merge(self):
        result = json.loads(self.run_hook("gh pr merge 5 --squash"))["hookSpecificOutput"]
        self.assertEqual(
            result["additionalContext"],
            "merge through safo-ship (head-pinned, waits for the required checks) "
            "and read review threads with safo-threads",
        )
        self.assertNotIn("permissionDecision", result)

    def test_data_is_not_a_merge(self):
        for command in (
            "'gh pr merge 5 --squash'", "echo gh pr merge 5 --squash",
            "# gh pr merge 5 --squash", "safo-ship repo 5",
        ):
            with self.subTest(command=command):
                self.assertEqual(self.run_hook(command), "")
