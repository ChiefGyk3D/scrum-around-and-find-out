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

    def test_status_recognizes_only_hint_commands(self) -> None:
        commands = {
            "echo safo-merge-hint": "absent",
            "/tmp/safo-merge-hint-disabled": "absent",
            "safo-merge-hint": "installed",
            "/opt/bin/safo-merge-hint": "installed",
            "python3 -m safo.merge_hint": "installed",
        }
        with tempfile.TemporaryDirectory() as directory:
            settings = Path(directory) / "settings.json"
            for command, expected in commands.items():
                with self.subTest(command=command):
                    data = {
                        "hooks": {
                            "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": command}]}]
                        }
                    }
                    settings.write_text(json.dumps(data))
                    stdout = io.StringIO()
                    code = cli.main(
                        ["hooks", "status", "--settings", str(settings)],
                        out=stdout,
                        err=io.StringIO(),
                        env={"HOME": directory},
                    )
                    self.assertEqual(code, 0)
                    self.assertIn(f"merge hint: {expected}", stdout.getvalue())

    def test_absolute_launcher_requires_executable_hint(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bindir = Path(directory) / "bin"
            bindir.mkdir()
            for name in ("safo", "safo-guard"):
                executable = bindir / name
                executable.write_text("#!/bin/sh\n")
                executable.chmod(0o755)
            hint = bindir / "safo-merge-hint"
            settings = Path(directory) / "settings.json"
            args = ["hooks", "install", "--command", str(bindir / "safo"), "--settings", str(settings)]
            for state in ("missing", "non-executable", "present"):
                with self.subTest(state=state):
                    if state != "missing":
                        hint.write_text("#!/bin/sh\n")
                        hint.chmod(0o644 if state == "non-executable" else 0o755)
                    stdout, stderr = io.StringIO(), io.StringIO()
                    code = cli.main(args, out=stdout, err=stderr, env={"HOME": directory})
                    if state == "present":
                        self.assertEqual(code, 0)
                        self.assertIn(str(hint), settings.read_text())
                    else:
                        self.assertNotEqual(code, 0)
                        self.assertIn("--command: no safo-merge-hint executable beside that safo", stderr.getvalue())
                        self.assertFalse(settings.exists())
