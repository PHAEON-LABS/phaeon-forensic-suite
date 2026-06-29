from __future__ import annotations

import json
import os
from dataclasses import dataclass

from forensic_suite.config import SETTINGS_FILE
from forensic_suite.engines.filter_registry import (
    FILTER_SPECS,
)


PRESET_LABELS = {
    "quick": "Schnell",
    "standard": "Standard",
    "deep": "Tiefenanalyse",
    "expert": "Experte",
}


QUICK_FILTERS = [
    "00_original",
    "01_gray",
    "03_clahe",
    "04_clahe_strong",
    "10_threshold",
    "11_threshold_inv",
    "30_otsu",
    "32_sauvola",
    "37_background_normalized",
]


STANDARD_FILTERS = [
    "00_original",
    "01_gray",
    "02_invert",
    "03_clahe",
    "04_clahe_strong",
    "05_highpass",
    "06_laplace",
    "07_sobel",
    "08_scharr",
    "09_canny",
    "10_threshold",
    "11_threshold_inv",
    "12_blackhat",
    "13_tophat",
    "14_red_channel",
    "15_green_channel",
    "16_blue_channel",
    "17_red_green_diff",
    "18_red_blue_diff",
    "19_green_blue_diff",
    "20_dark_mask",
    "21_roi_overlay",
    "22_equalize",
    "23_contrast_stretch",
    "24_gamma_070",
    "25_gamma_140",
    "26_unsharp",
    "27_median",
    "30_otsu",
    "32_sauvola",
    "34_opening",
    "35_closing",
    "37_background_normalized",
    "38_shading_corrected",
    "39_local_variance",
    "40_difference_of_gaussians",
]


OCR_PRESETS = {
    "quick": [
        "03_clahe",
        "11_threshold_inv",
    ],
    "standard": [
        "03_clahe",
        "11_threshold_inv",
        "30_otsu",
        "32_sauvola",
        "37_background_normalized",
    ],
    "deep": [
        "03_clahe",
        "04_clahe_strong",
        "10_threshold",
        "11_threshold_inv",
        "22_equalize",
        "23_contrast_stretch",
        "30_otsu",
        "32_sauvola",
        "33_niblack",
        "37_background_normalized",
        "38_shading_corrected",
    ],
    "expert": [
        "03_clahe",
        "04_clahe_strong",
        "10_threshold",
        "11_threshold_inv",
        "22_equalize",
        "23_contrast_stretch",
        "30_otsu",
        "32_sauvola",
        "33_niblack",
        "37_background_normalized",
        "38_shading_corrected",
    ],
}


@dataclass(frozen=True)
class AnalysisSettings:
    preset: str
    enabled_filters: list[str]
    ocr_filters: list[str]

    def to_dict(self):
        return {
            "preset": self.preset,
            "enabled_filters": self.enabled_filters,
            "ocr_filters": self.ocr_filters,
        }


def read_raw_settings():
    try:
        if SETTINGS_FILE.exists():
            data = json.loads(
                SETTINGS_FILE.read_text(
                    encoding="utf-8"
                )
            )

            if isinstance(data, dict):
                return data

    except (OSError, json.JSONDecodeError):
        pass

    return {}


def write_raw_settings(data):
    SETTINGS_FILE.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    temporary = SETTINGS_FILE.with_suffix(
        ".json.tmp"
    )

    temporary.write_text(
        json.dumps(
            data,
            indent=2,
            ensure_ascii=False,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )

    os.replace(
        temporary,
        SETTINGS_FILE,
    )


def load_analysis_settings(preset_override=None):
    raw = read_raw_settings()

    preset = str(
        preset_override
        if preset_override is not None
        else raw.get(
            "analysis_preset",
            "standard",
        )
    ).lower()

    if preset not in PRESET_LABELS:
        preset = "standard"

    all_filters = list(FILTER_SPECS.keys())

    if preset == "quick":
        enabled = QUICK_FILTERS.copy()

    elif preset == "standard":
        enabled = STANDARD_FILTERS.copy()

    elif preset == "deep":
        enabled = all_filters

    else:
        custom = raw.get(
            "custom_filters",
            [],
        )

        enabled = [
            name
            for name in custom
            if name in FILTER_SPECS
        ]

        if not enabled:
            enabled = all_filters

    enabled = [
        name
        for name in enabled
        if name in FILTER_SPECS
    ]

    ocr_filters = [
        name
        for name in OCR_PRESETS[preset]
        if name in enabled
    ]

    if not ocr_filters:
        ocr_filters = [
            name
            for name in (
                "03_clahe",
                "11_threshold_inv",
            )
            if name in enabled
        ]

    return AnalysisSettings(
        preset=preset,
        enabled_filters=enabled,
        ocr_filters=ocr_filters,
    )


def set_analysis_preset(preset):
    if preset not in PRESET_LABELS:
        raise ValueError(
            f"Ungültiges Analyseprofil: {preset}"
        )

    raw = read_raw_settings()
    raw["analysis_preset"] = preset
    write_raw_settings(raw)
