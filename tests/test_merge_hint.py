# SPDX-License-Identifier: Apache-2.0
"""The merge hint is advisory and only considers executable command words."""

import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from safo import cli, hooks, merge_hint


class MergeHintTest(unittest.TestCase):
    def run_hook(self, command: str) -> str:
        event = json.dumps({"tool_name": "Bash", "tool_input": {"command": command}})
        stdout = io.StringIO()
        with patch("sys.stdin", io.StringIO(event)), patch("sys.stdout", stdout):
            code = merge_hint.main()
        self.assertEqual(code, 0)
        return stdout.getvalue()

    def test_executed_merge(self) -> None:
        result = json.loads(self.run_hook("gh pr merge 5 --squash"))["hookSpecificOutput"]
        self.assertIn("safo-ship", result["additionalContext"])
        self.assertIn("safo-threads", result["additionalContext"])
        self.assertNotIn("permissionDecision", result)

    def test_data_is_not_a_merge(self) -> None:
        for command in (
            "'gh pr merge 5 --squash'",
            "echo gh pr merge 5 --squash",
            "# gh pr merge 5 --squash",
            "safo-ship repo 5",
        ):
            with self.subTest(command=command):
                self.assertEqual(self.run_hook(command), "")

    def test_installer_is_idempotent(self) -> None:
        settings, changed = hooks.merge_settings({}, "safo hooks probe", "safo-guard")
        self.assertTrue(changed)
        self.assertTrue(any(group.get("matcher") == "Bash" for group in settings["hooks"]["PreToolUse"]))
        _, changed = hooks.merge_settings(settings, "safo hooks probe", "safo-guard")
        self.assertFalse(changed)

    def test_malformed_input_fails_open(self) -> None:
        for payload in ("{", "[]", "null", "{}"):
            with self.subTest(payload=payload), patch("sys.stdin", io.StringIO(payload)):
                stdout = io.StringIO()
                with patch("sys.stdout", stdout):
                    self.assertEqual(merge_hint.main(), 0)
                self.assertEqual(stdout.getvalue(), "")

    def test_status_lists_the_installed_hint(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            settings = Path(directory) / "settings.json"
            data, _ = hooks.merge_settings({}, "safo hooks probe", "safo-guard")
            settings.write_text(json.dumps(data))
            stdout, stderr = io.StringIO(), io.StringIO()
            code = cli.main(
                ["hooks", "status", "--settings", str(settings)],
                out=stdout,
                err=stderr,
                env={"HOME": directory},
            )
            self.assertEqual(code, 0)
            self.assertIn("merge hint: installed", stdout.getvalue())
