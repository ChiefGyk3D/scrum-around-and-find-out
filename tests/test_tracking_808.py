# SPDX-License-Identifier: Apache-2.0
"""Reason-only coverage for malformed tracking lines."""

import unittest

from safo import tracking


class TrackingReasonTests(unittest.TestCase):
    def test_near_misses_are_denied_without_echoing_the_brief(self) -> None:
        for line in (
            "- issue: acme/widgets#12",
            "issue: acme/widgets#12 (private note)",
            "Issue: acme/widgets#12 (private note)",
            "* issue:",
            "  1. issue: acme/widgets#12 extra",
            "+ issue: acme/widgets#12",
            "1) issue: acme/widgets#12",
        ):
            with self.subTest(line=line):
                verdict = tracking.check(line, lambda ref: "open")
                self.assertIsNotNone(verdict)
                if verdict is None:
                    continue
                self.assertEqual(verdict[0], "no-issue")
                self.assertIn("the brief has an `issue:` line but it must hold only", verdict[1])
                self.assertNotIn(line, verdict[1])

    def test_missing_line_keeps_existing_reason(self) -> None:
        verdict = tracking.check("Nothing to track here.", lambda ref: "open")
        self.assertIsNotNone(verdict)
        if verdict is not None:
            self.assertEqual(verdict[0], "no-issue")
            self.assertIn("the brief names no tracking item", verdict[1])

    def test_valid_uppercase_line_is_still_accepted(self) -> None:
        self.assertIsNone(tracking.check("Issue: acme/widgets#12", lambda ref: "open"))
