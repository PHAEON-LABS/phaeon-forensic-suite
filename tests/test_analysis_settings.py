from __future__ import annotations

import os
import unittest

os.environ.setdefault("FORENSIC_STARTUP_HOUSEKEEPING", "0")

from forensic_suite.config import VERSION
from forensic_suite.core.analysis_settings import (
    load_analysis_settings,
)


class AnalysisSettingsTests(unittest.TestCase):
    def test_development_version(self):
        self.assertEqual(VERSION, "2.18-dev")

    def test_quick_preset(self):
        settings = load_analysis_settings(
            preset_override="quick"
        )

        self.assertEqual(settings.preset, "quick")
        self.assertEqual(len(settings.enabled_filters), 9)
        self.assertEqual(len(settings.ocr_filters), 2)
        self.assertEqual(
            settings.enabled_filters,
            [
                "00_original",
                "01_gray",
                "03_clahe",
                "04_clahe_strong",
                "10_threshold",
                "11_threshold_inv",
                "30_otsu",
                "32_sauvola",
                "37_background_normalized",
            ],
        )

    def test_standard_preset(self):
        settings = load_analysis_settings(
            preset_override="standard"
        )

        self.assertEqual(settings.preset, "standard")
        self.assertEqual(len(settings.enabled_filters), 36)
        self.assertEqual(len(settings.ocr_filters), 5)

    def test_invalid_preset_falls_back_to_standard(self):
        settings = load_analysis_settings(
            preset_override="not-a-preset"
        )

        self.assertEqual(settings.preset, "standard")
        self.assertEqual(len(settings.enabled_filters), 36)


if __name__ == "__main__":
    unittest.main()
