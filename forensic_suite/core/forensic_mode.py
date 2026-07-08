from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping


STANDARD_MODE = "standard"
FORENSIC_MODE = "forensic"
SUPPORTED_FORENSIC_MODES = {
    STANDARD_MODE,
    FORENSIC_MODE,
}


@dataclass(frozen=True)
class ForensicModePolicy:
    mode: str = STANDARD_MODE
    raw_content_enabled: bool = False
    debug_details_enabled: bool = False

    @property
    def enabled(self) -> bool:
        return self.mode == FORENSIC_MODE

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "forensic_mode_policy_v1",
            "mode": self.mode,
            "enabled": self.enabled,
            "raw_content_enabled": self.raw_content_enabled,
            "debug_details_enabled": self.debug_details_enabled,
            "privacy_notice": (
                "Standard output remains privacy-safe. Raw recovered "
                "content and debug details require a separate explicit "
                "export or debug option."
            ),
        }


def forensic_mode_policy(
    *,
    forensic_mode: bool = False,
    raw_content_enabled: bool = False,
    debug_details_enabled: bool = False,
) -> ForensicModePolicy:
    return ForensicModePolicy(
        mode=FORENSIC_MODE if forensic_mode else STANDARD_MODE,
        raw_content_enabled=(
            bool(raw_content_enabled)
            if forensic_mode
            else False
        ),
        debug_details_enabled=(
            bool(debug_details_enabled)
            if forensic_mode
            else False
        ),
    )


def policy_from_mapping(
    value: Mapping[str, Any] | None,
) -> ForensicModePolicy:
    if not isinstance(value, Mapping):
        return forensic_mode_policy()

    mode = str(value.get("mode", STANDARD_MODE))

    if mode not in SUPPORTED_FORENSIC_MODES:
        mode = STANDARD_MODE

    return forensic_mode_policy(
        forensic_mode=mode == FORENSIC_MODE,
        raw_content_enabled=bool(
            value.get("raw_content_enabled", False)
        ),
        debug_details_enabled=bool(
            value.get("debug_details_enabled", False)
        ),
    )
