"""Tests for the runtime settings store and validator.

The environment variable keeps these tests away from the real per-user
settings file, and every test restores the defaults before finishing so the
classifier tests are unaffected.
"""

from __future__ import annotations

import copy
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import config
import settings
from classifier import classify
from dfas import long_url


class SettingsTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

        path = str(Path(self.tmp.name) / "phishdfa" / "settings.json")
        self.env = mock.patch.dict(os.environ, {settings.ENV_PATH: path})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.addCleanup(settings.apply, copy.deepcopy(settings.DEFAULTS))

    def _valid_form(self) -> dict[str, str]:
        values = settings.current()
        form = {key: "\n".join(values[key]) for key in settings.LIST_KEYS}
        form["LOOKALIKE_SEPARATOR"] = values["LOOKALIKE_SEPARATOR"]
        for key in settings.NUMERIC_KEYS:
            form[key] = str(values[key])
        for key in settings.WEIGHT_KEYS:
            form[f"weight_{key}"] = str(values["WEIGHTS"][key])
        return form


class TestSettingsStore(SettingsTestCase):
    def test_missing_file_returns_defaults(self):
        self.assertEqual(settings.load(), settings.DEFAULTS)

    def test_save_and_load_roundtrip(self):
        data = copy.deepcopy(settings.DEFAULTS)
        data["WEIGHTS"]["long_url"] = 42
        data["SUSPICIOUS_TLDS"] = [".TK", "foo", "tk"]

        settings.save(data)
        loaded = settings.load()

        self.assertEqual(loaded["WEIGHTS"]["long_url"], 42)
        self.assertEqual(loaded["SUSPICIOUS_TLDS"], ["foo", "tk"])

    def test_apply_rebuilds_dfa_and_affects_classification(self):
        data = copy.deepcopy(settings.DEFAULTS)
        data["WEIGHTS"]["long_url"] = 99
        data["MAX_URL_LENGTH"] = 100
        settings.apply(data)

        self.assertEqual(config.WEIGHTS["long_url"], 99)
        self.assertEqual(long_url.WEIGHT, 99)
        self.assertEqual(long_url.MAX_LENGTH, 100)

        result = classify("https://example.com/" + "a" * 101)
        self.assertEqual(result["score"], 99)
        self.assertEqual(result["classification"], "High Risk")

    def test_reset_restores_defaults_and_removes_file(self):
        data = copy.deepcopy(settings.DEFAULTS)
        data["WEIGHTS"]["long_url"] = 42
        settings.save(data)
        settings.apply(data)
        self.assertTrue(Path(settings.settings_path()).exists())

        settings.reset()

        self.assertFalse(Path(settings.settings_path()).exists())
        self.assertEqual(config.WEIGHTS, settings.DEFAULTS["WEIGHTS"])
        self.assertEqual(long_url.WEIGHT, settings.DEFAULTS["WEIGHTS"]["long_url"])


class TestSettingsForm(SettingsTestCase):
    def test_valid_form_parses(self):
        data, errors = settings.parse_form(self._valid_form())
        self.assertEqual(errors, [])
        self.assertEqual(data["WEIGHTS"], settings.DEFAULTS["WEIGHTS"])

    def test_lists_are_lowercased_and_deduplicated(self):
        form = self._valid_form()
        form["SUSPICIOUS_TLDS"] = ".TK, tk\nXYZ\n"
        data, errors = settings.parse_form(form)
        self.assertEqual(errors, [])
        self.assertEqual(data["SUSPICIOUS_TLDS"], ["tk", "xyz"])

    def test_empty_list_is_rejected(self):
        form = self._valid_form()
        form["DANGEROUS_KEYWORDS"] = " , \n"
        _, errors = settings.parse_form(form)
        self.assertTrue(any("Dangerous keywords" in error for error in errors))

    def test_threshold_order_is_enforced(self):
        form = self._valid_form()
        form["SAFE_BELOW"] = "90"
        form["SUSPICIOUS_BELOW"] = "60"
        _, errors = settings.parse_form(form)
        self.assertTrue(any("ascending" in error or "satisfy" in error for error in errors))

    def test_bad_weight_is_rejected(self):
        form = self._valid_form()
        form["weight_long_url"] = "lots"
        _, errors = settings.parse_form(form)
        self.assertTrue(any("Weight for long url" in error for error in errors))

    def test_dot_separator_is_rejected(self):
        form = self._valid_form()
        form["LOOKALIKE_SEPARATOR"] = "."
        _, errors = settings.parse_form(form)
        self.assertTrue(any("Lookalike separator" in error for error in errors))

    def test_zero_total_weight_is_rejected(self):
        form = self._valid_form()
        for key in settings.WEIGHT_KEYS:
            form[f"weight_{key}"] = "0"
        _, errors = settings.parse_form(form)
        self.assertTrue(any("greater than zero" in error for error in errors))

    def test_threshold_above_total_weight_is_rejected(self):
        form = self._valid_form()
        form["HIGHLY_SUSPICIOUS_BELOW"] = "999"
        _, errors = settings.parse_form(form)
        self.assertTrue(any("unreachable" in error for error in errors))


if __name__ == "__main__":
    unittest.main(verbosity=2)
