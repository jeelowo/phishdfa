"""Tests for the sample URL library shown in the analyzer.

The samples are part of the user-facing demo, so we check that every entry is
well formed and that the analyzer can classify it without raising.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

import settings

# Importing app calls settings.bootstrap().  Point it at a missing file so the
# suite always exercises the checked-in defaults, not whatever the developer
# last saved from the Settings page.
_TEST_SETTINGS = Path(tempfile.gettempdir()) / "phishdfa-tests-no-overrides.json"
_TEST_SETTINGS.unlink(missing_ok=True)
os.environ.setdefault(settings.ENV_PATH, str(_TEST_SETTINGS))

from app import SAMPLE_COUNT, SAMPLE_GROUPS, app  # noqa: E402
from classifier import classify  # noqa: E402


class SampleLibraryTestCase(unittest.TestCase):
    def test_groups_are_populated(self) -> None:
        self.assertGreater(len(SAMPLE_GROUPS), 1)
        for category, items in SAMPLE_GROUPS:
            with self.subTest(category=category):
                self.assertTrue(category)
                self.assertTrue(items)

    def test_count_matches_entries(self) -> None:
        total = sum(len(items) for _, items in SAMPLE_GROUPS)
        self.assertEqual(total, SAMPLE_COUNT)

    def test_every_sample_classifies(self) -> None:
        for category, items in SAMPLE_GROUPS:
            for label, url in items:
                with self.subTest(category=category, label=label):
                    self.assertTrue(label)
                    self.assertTrue(url)
                    result = classify(url)
                    self.assertIsInstance(result["score"], int)
                    self.assertLessEqual(result["score"], result["score_max"])
                    self.assertIn(
                        result["classification"],
                        {
                            "No flags detected",
                            "Low Risk",
                            "Suspicious",
                            "Highly Suspicious",
                            "High Risk",
                        },
                    )

    def test_flag_combinations_are_unique(self) -> None:
        seen: dict[tuple[str, ...], str] = {}
        for category, items in SAMPLE_GROUPS:
            for label, url in items:
                with self.subTest(category=category, label=label):
                    combo = tuple(sorted(classify(url)["triggered"]))
                    self.assertNotIn(
                        combo,
                        seen,
                        f"{label!r} repeats the flags of {seen.get(combo)!r}: {combo}",
                    )
                    seen[combo] = label

    def test_index_renders_collapsible_library(self) -> None:
        page = app.test_client().get("/").get_data(as_text=True)
        self.assertIn('class="sample-library"', page)
        self.assertIn("Sample URLs", page)
        self.assertIn(f"{SAMPLE_COUNT} examples", page)
        for category, _ in SAMPLE_GROUPS:
            self.assertIn(category, page)

    def test_sidebar_lists_flagged_dfas(self) -> None:
        page = (
            app.test_client()
            .get("/", query_string={"url": "https://paypal-secure.example.com/login"})
            .get_data(as_text=True)
        )
        self.assertIn('class="workspace-aside"', page)
        self.assertIn('class="flag-list"', page)
        self.assertIn('class="flag-weight"', page)
        self.assertIn('class="flag-total"', page)
        self.assertIn("Lookalike subdomain", page)
        self.assertIn("Dangerous keyword", page)

    def test_sidebar_reports_no_flags(self) -> None:
        page = (
            app.test_client()
            .get("/", query_string={"url": "https://www.google.com"})
            .get_data(as_text=True)
        )
        self.assertIn(
            "No flags detected. None of the eight DFAs accepted this URL.",
            page,
        )

    def test_sample_link_is_analyzed(self) -> None:
        target = "https://gcash-verify.example.com/account"
        response = app.test_client().get("/", query_string={"url": target})
        self.assertEqual(response.status_code, 200)
        body = response.get_data(as_text=True)
        self.assertIn("Lookalike subdomain", body)
        self.assertIn("Dangerous keyword", body)


if __name__ == "__main__":
    unittest.main()
